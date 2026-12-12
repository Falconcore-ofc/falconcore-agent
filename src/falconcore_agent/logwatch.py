"""Log analysis, like OSSEC/Wazuh logcollector + analysisd, for authentication events.

Reads only what is new since the last run from the system's authentication logs:
  Linux    /var/log/auth.log or /var/log/secure (the user needs to be in the `adm` group,
           as Ubuntu's first user is), otherwise the systemd journal
  macOS    the unified log (`log show`) for sshd, sudo and su
  Windows  the Security event log (needs the agent to run as Administrator)

Rules:
  log.ssh_bruteforce    >= threshold failed SSH logins from one address in a run (high)
  log.ssh_login         successful SSH login (low; an audit trail of who logged in from where)
  log.sudo_failure      wrong sudo password (medium)
  log.sudo_denied       user not allowed to sudo tried anyway (high)
  log.su_failure        failed su (medium)
  log.account_created   new user or group (high)
  log.admin_granted     user added to sudo/admin/wheel/Administrators (high)
  log.win_bruteforce    >= threshold failed Windows logons from one address/user (high)
"""

import json
import os
import platform
import re
import subprocess
import time
from datetime import datetime

from .detection import Finding

IP = r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})"
SSH_FAIL = [re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from " + IP),
            re.compile(r"Invalid user (\S*) from " + IP)]
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from " + IP)
SUDO_FAIL = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) ?: .*(?:incorrect password attempt|authentication failure)|pam_unix\(sudo:auth\): authentication failure.*ruser=(\S*)")
SUDO_DENY = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) ?: .*(?:NOT in sudoers|user NOT authorized)")
SU_FAIL = re.compile(r"(?:FAILED SU \(to (\S+)\) (\S+)|pam_unix\(su(?:-l)?:auth\): authentication failure.*ruser=(\S*))")
USER_ADD = re.compile(r"(?:useradd|adduser)(?:\[\d+\])?: new (user|group): name=([^,\s]+)")
ADMIN_ADD = re.compile(r"(?:usermod|gpasswd|useradd)(?:\[\d+\])?: .*add '?([^' ]+)'? to (?:shadow )?group '?(sudo|admin|wheel|root)'?")

LINUX_FILES = ["/var/log/auth.log", "/var/log/secure"]
JOURNAL_IDS = ["sshd", "sudo", "su", "useradd", "usermod", "groupadd", "gpasswd", "adduser", "sshd-session"]
MAC_PREDICATE = ('process == "sshd" OR process == "sshd-session" OR process == "sudo" OR process == "su" '
                 'OR process == "sysadminctl" OR process == "dscl"')


def analyze(lines, bruteforce_threshold=10, day=None):
    """Pure: findings from log lines. Returns (findings, offender_ips)."""
    day = day or time.strftime("%Y-%m-%d")
    findings, fails, users_by_ip, seen = [], {}, {}, set()

    def add(f):
        if f.key not in seen:
            seen.add(f.key)
            findings.append(f)

    for line in lines:
        for rx in SSH_FAIL:
            m = rx.search(line)
            if m:
                user, ip = m.group(1) or "?", m.group(2)
                fails[ip] = fails.get(ip, 0) + 1
                users_by_ip.setdefault(ip, set()).add(user)
                break
        else:
            m = SSH_OK.search(line)
            if m:
                method, user, ip = m.groups()
                add(Finding("network", "log.ssh_login", "low", f"SSH login: {user} from {ip} ({method})",
                            f"log.ssh_login:{user}:{ip}:{day}",
                            {"category": "log_analysis", "user": user, "remote_addr": ip, "method": method,
                             "line": line[-300:]}))
                continue
            m = SUDO_DENY.search(line)
            if m:
                add(Finding("process", "log.sudo_denied", "high", f"{m.group(1)} tried sudo but is not allowed",
                            f"log.sudo_denied:{m.group(1)}:{day}",
                            {"category": "log_analysis", "user": m.group(1), "line": line[-300:]}))
                continue
            m = SUDO_FAIL.search(line)
            if m:
                user = m.group(1) or m.group(2) or "?"
                add(Finding("process", "log.sudo_failure", "medium", f"Failed sudo password for {user}",
                            f"log.sudo_failure:{user}:{day}",
                            {"category": "log_analysis", "user": user, "line": line[-300:]}))
                continue
            m = SU_FAIL.search(line)
            if m:
                user = m.group(2) or m.group(3) or "?"
                add(Finding("process", "log.su_failure", "medium", f"Failed su by {user}",
                            f"log.su_failure:{user}:{day}",
                            {"category": "log_analysis", "user": user, "line": line[-300:]}))
                continue
            m = ADMIN_ADD.search(line)
            if m:
                add(Finding("process", "log.admin_granted", "high", f"{m.group(1)} was added to the {m.group(2)} group",
                            f"log.admin_granted:{m.group(1)}:{m.group(2)}",
                            {"category": "log_analysis", "user": m.group(1), "group": m.group(2), "line": line[-300:]}))
                continue
            m = USER_ADD.search(line)
            if m:
                add(Finding("process", "log.account_created", "high", f"New {m.group(1)} created: {m.group(2)}",
                            f"log.account_created:{m.group(1)}:{m.group(2)}",
                            {"category": "log_analysis", "kind": m.group(1), "name": m.group(2), "line": line[-300:]}))
    offenders = []
    for ip, n in sorted(fails.items(), key=lambda x: -x[1]):
        if n >= bruteforce_threshold:
            offenders.append(ip)
            users = sorted(users_by_ip[ip])
            add(Finding("network", "log.ssh_bruteforce", "high",
                        f"SSH brute force: {n} failed logins from {ip}" + (f" (users: {', '.join(users[:5])})" if users else ""),
                        f"log.ssh_bruteforce:{ip}:{day}",
                        {"category": "log_analysis", "remote_addr": ip, "failures": n, "users": users[:20]}))
    return findings, offenders


def parse_windows_events(text, threshold=10, day=None):
    """`wevtutil qe Security /f:text` output -> (findings, offenders)."""
    day = day or time.strftime("%Y-%m-%d")
    findings, fails = [], {}
    for block in re.split(r"\n(?=Event\[\d+\])", text):
        eid = re.search(r"Event ID:\s*(\d+)", block)
        if not eid:
            continue
        eid = eid.group(1)
        if eid == "4625":
            ip = re.search(r"Source Network Address:\s*(\S+)", block)
            user = re.findall(r"Account Name:\s*(\S+)", block)
            src = ip.group(1) if ip and ip.group(1) not in ("-", "::1", "127.0.0.1") else (user[-1] if user else "?")
            fails[src] = fails.get(src, 0) + 1
        elif eid == "4720":
            name = re.findall(r"Account Name:\s*(\S+)", block)
            findings.append(Finding("process", "log.account_created", "high", f"New Windows account created: {name[-1] if name else '?'}",
                                    f"log.account_created:win:{name[-1] if name else '?'}", {"category": "log_analysis"}))
        elif eid in ("4732", "4728"):
            grp = re.search(r"Group Name:\s*(.+)", block)
            mem = re.search(r"Member:\s*\n\s*Security ID:\s*(\S+)", block)
            g = grp.group(1).strip() if grp else "?"
            if re.search(r"admin", g, re.I):
                findings.append(Finding("process", "log.admin_granted", "high", f"Account added to {g}",
                                        f"log.admin_granted:win:{mem.group(1) if mem else '?'}:{g}", {"category": "log_analysis", "group": g}))
    offenders = []
    for src, n in fails.items():
        if n >= threshold:
            offenders.append(src)
            findings.append(Finding("network", "log.win_bruteforce", "high", f"Windows logon brute force: {n} failures from {src}",
                                    f"log.win_bruteforce:{src}:{day}",
                                    {"category": "log_analysis", "remote_addr": src, "failures": n}))
    return findings, offenders


class LogWatcher:
    def __init__(self, state_path, threshold=10, system=None):
        self.state_path = state_path
        self.threshold = threshold
        self.system = system or platform.system()
        self.cursor = {}
        self.source = None
        self.last_error = None
        try:
            with open(state_path) as f:
                self.cursor = json.load(f).get("cursor") or {}
        except (OSError, ValueError):
            pass

    def _save(self):
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"cursor": self.cursor}, f)
        os.replace(tmp, self.state_path)

    # ------------------------------------------------------------------ sources
    def _read_file(self, path, max_bytes=20 * 1024 * 1024):
        st = os.stat(path)
        cur = self.cursor.get(path) or {}
        offset = cur.get("offset", 0) if cur.get("inode") == st.st_ino and cur.get("offset", 0) <= st.st_size else 0
        if not cur:
            offset = max(0, st.st_size - 256 * 1024)  # first run: just the recent tail
        with open(path, "rb") as f:
            f.seek(max(offset, st.st_size - max_bytes))
            data = f.read()
        self.cursor[path] = {"inode": st.st_ino, "offset": st.st_size}
        return data.decode("utf-8", "replace").splitlines()

    def _since(self, key, now, first_window=3600):
        since = self.cursor.get(key, {}).get("since") or now - first_window
        return max(since, now - 86400)

    def read_lines(self, now=None):
        now = now or time.time()
        if self.system == "Linux":
            for p in LINUX_FILES:
                if os.path.exists(p):
                    try:
                        self.source = p
                        return self._read_file(p)
                    except PermissionError:
                        continue
            since = self._since("journal", now)
            cmd = ["journalctl", "--no-pager", "-o", "short-iso", "--since", f"@{int(since)}"]
            for t in JOURNAL_IDS:
                cmd += ["-t", t]
            out = self._run(cmd)
            self.cursor["journal"] = {"since": now}
            self.source = "journald"
            return out.splitlines()
        if self.system == "Darwin":
            since = self._since("unified", now)
            start = datetime.fromtimestamp(since).strftime("%Y-%m-%d %H:%M:%S")
            out = self._run(["log", "show", "--style", "syslog", "--start", start, "--predicate", MAC_PREDICATE], timeout=120)
            self.cursor["unified"] = {"since": now}
            self.source = "unified log"
            return out.splitlines()
        return []

    def _run(self, cmd, timeout=60):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                               stdin=subprocess.DEVNULL)
            if p.returncode != 0 and not p.stdout:
                self.last_error = (p.stderr or "").strip()[:200] or f"{cmd[0]} exited {p.returncode}"
            return p.stdout or ""
        except (OSError, subprocess.SubprocessError) as e:
            self.last_error = str(e)[:200]
            return ""

    def run(self, now=None):
        """Returns (findings, offender ips, scan-run record)."""
        started = now or time.time()
        self.last_error = None
        if self.system == "Windows":
            since_ms = int((started - self._since("security", started)) * 1000)
            q = f"*[System[(EventID=4625 or EventID=4720 or EventID=4728 or EventID=4732) and TimeCreated[timediff(@SystemTime) <= {since_ms}]]]"
            out = self._run(["wevtutil", "qe", "Security", f"/q:{q}", "/f:text", "/c:2000"])
            self.cursor["security"] = {"since": started}
            self.source = "Windows Security log"
            findings, offenders = parse_windows_events(out, self.threshold)
            lines = out.count("Event[")
        else:
            lines_list = self.read_lines(started)
            findings, offenders = analyze(lines_list, self.threshold)
            lines = len(lines_list)
        self._save()
        rec = {"kind": "log_analysis", "trigger": "scheduled", "startedAt": started, "finishedAt": time.time(),
               "engine": self.source or "logs", "scanned": lines, "detections": len(findings),
               "error": self.last_error, "details": {"source": self.source}}
        return findings, offenders, rec

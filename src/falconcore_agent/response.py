"""Response actions: sinkholing (DNS control) and blocking addresses on this host.

Rules come from two places:
  * the falconcore.io console: an admin sinkholes a domain or blocks an IP for one host or
    for every host in the organization (GET /api/agent/sinkhole), and
  * active response on the host itself, e.g. temporarily blocking an IP that is
    brute-forcing SSH (off unless `active_response.enabled` is true in the config).

Domains are sinkholed in the hosts file (they resolve to 0.0.0.0 / ::), inside a block the
agent manages between marker lines. IPs are dropped in both directions by the OS firewall:
nftables (or iptables) on Linux, a pf anchor on macOS, Windows Defender Firewall rules on
Windows. Every apply rewrites the whole managed set, so it is idempotent and removing a
rule in the console removes it from the host.

Changing the hosts file or firewall needs administrator rights. The agent normally runs as
the logged-in user, so it uses them only when it has them: running as root/Administrator,
or passwordless sudo for this user. Otherwise each rule reports "needs_privilege" to the
console, and `sudo falconcore-agent sinkhole apply` applies the saved rules once.
"""

import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import time

BEGIN = "# >>> falconcore sinkhole (managed by falconcore-agent; edit in the falconcore.io console) >>>"
END = "# <<< falconcore sinkhole <<<"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
NEVER_BLOCK = ["127.0.0.0/8", "::1/128", "0.0.0.0/8", "169.254.0.0/16", "fe80::/10"]
WIN_RULE = "FalconCore Sinkhole"
PF_ANCHOR = "com.apple/falconcore"


def hosts_path(system=None):
    system = system or platform.system()
    if system == "Windows":
        return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
    return "/etc/hosts"


# --------------------------------------------------------------------------- validation

def normalize_rule(r):
    """A console or local rule -> {"id","kind","value",...} or None if invalid/unsafe."""
    if not isinstance(r, dict):
        return None
    kind, value = str(r.get("kind") or "").lower(), str(r.get("value") or "").strip().lower().rstrip(".")
    if kind == "domain":
        if not DOMAIN_RE.match(value) or value in ("localhost", "falconcore.io") or value.endswith(".falconcore.io"):
            return None
    elif kind == "ip":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if net.prefixlen < (8 if net.version == 4 else 32):
            return None
        if any(net.overlaps(ipaddress.ip_network(n)) for n in NEVER_BLOCK if ipaddress.ip_network(n).version == net.version):
            return None
        value = str(net) if net.num_addresses > 1 else str(net.network_address)
    else:
        return None
    return {"id": str(r.get("id") or f"{kind}:{value}"), "kind": kind, "value": value,
            "source": r.get("source") or "console", "expires": r.get("expires")}


# --------------------------------------------------------------------------- hosts file (domains)

def render_hosts(current, domains):
    """Hosts-file text with the managed block replaced (or removed when no domains)."""
    lines = current.splitlines()
    out, inside = [], False
    for line in lines:
        if line.strip() == BEGIN:
            inside = True
            continue
        if line.strip() == END:
            inside = False
            continue
        if not inside:
            out.append(line)
    while out and not out[-1].strip():
        out.pop()
    if domains:
        out += ["", BEGIN]
        for d in sorted(set(domains)):
            out += [f"0.0.0.0 {d}", f":: {d}"]
        out.append(END)
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- firewall (IPs)

def split_ips(ips):
    v4, v6 = [], []
    for ip in sorted(set(ips)):
        (v6 if ":" in ip else v4).append(ip)
    return v4, v6


def nft_script(ips):
    v4, v6 = split_ips(ips)
    lines = [
        "table inet falconcore {}",
        "delete table inet falconcore",
        "table inet falconcore {",
        "  set sinkhole4 { type ipv4_addr; flags interval; " + (f"elements = {{ {', '.join(v4)} }}; " if v4 else "") + "}",
        "  set sinkhole6 { type ipv6_addr; flags interval; " + (f"elements = {{ {', '.join(v6)} }}; " if v6 else "") + "}",
        "  chain out { type filter hook output priority 0; ip daddr @sinkhole4 drop; ip6 daddr @sinkhole6 drop; }",
        "  chain in { type filter hook input priority 0; ip saddr @sinkhole4 drop; ip6 saddr @sinkhole6 drop; }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def iptables_commands(ips):
    v4, v6 = split_ips(ips)
    cmds = []
    for tool, addrs in (("iptables", v4), ("ip6tables", v6)):
        cmds += [[tool, "-N", "FALCONCORE"], [tool, "-F", "FALCONCORE"]]
        for hook, flag in (("OUTPUT", "-d"), ("INPUT", "-s")):
            cmds.append([tool, "-C", hook, "-j", "FALCONCORE"])  # checked; inserted when missing
        for a in addrs:
            cmds += [[tool, "-A", "FALCONCORE", "-d", a, "-j", "DROP"], [tool, "-A", "FALCONCORE", "-s", a, "-j", "DROP"]]
    return cmds


def pf_rules(ips):
    if not ips:
        return ""
    return (f"table <falconcore_sinkhole> persist {{ {' '.join(sorted(set(ips)))} }}\n"
            "block drop out quick to <falconcore_sinkhole>\n"
            "block drop in quick from <falconcore_sinkhole>\n")


def windows_commands(ips):
    cmds = [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE}"]]
    if ips:
        joined = ",".join(sorted(set(ips)))
        for d in ("out", "in"):
            cmds.append(["netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE}", f"dir={d}",
                         "action=block", f"remoteip={joined}", "enable=yes"])
    return cmds


def flush_dns_commands(system):
    if system == "Darwin":
        return [["dscacheutil", "-flushcache"], ["killall", "-HUP", "mDNSResponder"]]
    if system == "Windows":
        return [["ipconfig", "/flushdns"]]
    return [["resolvectl", "flush-caches"]] if shutil.which("resolvectl") else []


# --------------------------------------------------------------------------- privilege

def is_admin(system=None):
    system = system or platform.system()
    if system == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def passwordless_sudo():
    if not shutil.which("sudo"):
        return False
    try:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5,
                              stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class Runner:
    """Runs privileged commands directly (as root/admin) or through `sudo -n`."""

    def __init__(self, system=None):
        self.system = system or platform.system()
        self.admin = is_admin(self.system)
        self.sudo = not self.admin and self.system != "Windows" and passwordless_sudo()

    @property
    def privileged(self):
        return self.admin or self.sudo

    def run(self, cmd, input=None, timeout=60):
        full = (["sudo", "-n"] + cmd) if self.sudo else cmd
        try:
            p = subprocess.run(full, input=input, capture_output=True, text=True, timeout=timeout, errors="replace",
                               stdin=None if input is not None else subprocess.DEVNULL)
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except (OSError, subprocess.SubprocessError) as e:
            return -1, str(e)


# --------------------------------------------------------------------------- manager

class Sinkhole:
    def __init__(self, state_path, system=None, runner=None):
        self.state_path = state_path
        self.system = system or platform.system()
        self._runner = runner
        self.console_rules = []
        self.local_rules = []       # active-response blocks: {"id","kind","value","source","expires"}
        self.status = {}            # rule id -> {"state","message","at"}
        self.last_applied = None    # (sorted domains, sorted ips) actually in place
        try:
            with open(state_path) as f:
                d = json.load(f)
            self.console_rules = d.get("console_rules") or []
            self.local_rules = d.get("local_rules") or []
            self.status = d.get("status") or {}
            la = d.get("last_applied")
            self.last_applied = (la[0], la[1]) if la else None
        except (OSError, ValueError):
            pass

    @property
    def runner(self):
        if self._runner is None:
            self._runner = Runner(self.system)
        return self._runner

    def save(self):
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"console_rules": self.console_rules, "local_rules": self.local_rules, "status": self.status,
                       "last_applied": list(self.last_applied) if self.last_applied else None}, f, indent=1)
        os.replace(tmp, self.state_path)

    def set_console_rules(self, rules):
        self.console_rules = [r for r in (normalize_rule(x) for x in rules or []) if r]
        valid = {r["id"] for r in self.console_rules}
        for x in rules or []:
            rid = str((x or {}).get("id") or "")
            if rid and rid not in valid:
                self.status[rid] = {"state": "rejected", "message": "invalid or protected address", "at": time.time()}

    def add_local_block(self, ip, minutes, reason):
        r = normalize_rule({"kind": "ip", "value": ip, "id": f"ar:{ip}", "source": "active_response",
                            "expires": time.time() + minutes * 60})
        if not r:
            return None
        r["reason"] = reason
        self.local_rules = [x for x in self.local_rules if x["id"] != r["id"]] + [r]
        return r

    def active_rules(self, now=None):
        now = now or time.time()
        self.local_rules = [r for r in self.local_rules if not r.get("expires") or r["expires"] > now]
        return self.console_rules + self.local_rules

    def desired(self, now=None):
        rules = self.active_rules(now)
        domains = sorted({r["value"] for r in rules if r["kind"] == "domain"})
        ips = sorted({r["value"] for r in rules if r["kind"] == "ip"})
        return domains, ips

    def apply(self, force=False, now=None):
        """Bring the host in line with the rules. Returns {rule id: status}."""
        domains, ips = self.desired(now)
        rules = self.active_rules(now)
        at = time.time()
        if not force and self.last_applied == (domains, ips):
            for r in rules:
                self.status.setdefault(r["id"], {"state": "applied", "message": None, "at": at})
            self.save()
            return self.status
        if not self.runner.privileged:
            msg = ("needs administrator rights: run the agent as root/Administrator, allow passwordless sudo, "
                   "or run `sudo falconcore-agent sinkhole apply`")
            for r in rules:
                self.status[r["id"]] = {"state": "needs_privilege", "message": msg, "at": at}
            self.save()
            return self.status
        dom_err = self._apply_domains(domains)
        ip_err = self._apply_ips(ips)
        for r in rules:
            err = dom_err if r["kind"] == "domain" else ip_err
            self.status[r["id"]] = {"state": "failed" if err else "applied", "message": err, "at": at}
        if not dom_err and not ip_err:
            self.last_applied = (domains, ips)
        live = {r["id"] for r in rules}
        for rid in list(self.status):
            if rid not in live:
                self.status[rid] = {"state": "removed", "message": None, "at": at}
        self.save()
        return self.status

    def _apply_domains(self, domains):
        path = hosts_path(self.system)
        try:
            with open(path, errors="replace") as f:
                current = f.read()
        except OSError as e:
            return f"cannot read {path}: {e}"
        new = render_hosts(current, domains)
        if new == current:
            return None
        if self.runner.admin:
            try:
                tmp = path + ".falconcore.tmp"
                with open(tmp, "w") as f:
                    f.write(new)
                shutil.copymode(path, tmp)
                os.replace(tmp, path)
            except OSError as e:
                return f"cannot write {path}: {e}"
        else:
            code, out = self.runner.run(["tee", path], input=new)
            if code != 0:
                return f"cannot write {path}: {out.strip()[:200]}"
        for cmd in flush_dns_commands(self.system):
            self.runner.run(cmd, timeout=20)
        return None

    def _apply_ips(self, ips):
        if self.system == "Linux":
            if shutil.which("nft") or os.path.exists("/usr/sbin/nft"):
                code, out = self.runner.run(["nft", "-f", "-"], input=nft_script(ips))
                return None if code == 0 else f"nft: {out.strip()[:200]}"
            for cmd in iptables_commands(ips):
                code, out = self.runner.run(cmd)
                if cmd[1] == "-C" and code != 0:
                    hook = cmd[2]
                    code, out = self.runner.run([cmd[0], "-I", hook, "1", "-j", "FALCONCORE"])
                if code != 0 and cmd[1] not in ("-N",):
                    return f"{cmd[0]}: {out.strip()[:200]}"
            return None
        if self.system == "Darwin":
            code, out = self.runner.run(["pfctl", "-a", PF_ANCHOR, "-f", "-"], input=pf_rules(ips) or "\n")
            if code != 0:
                return f"pfctl: {out.strip()[:200]}"
            if ips:
                self.runner.run(["pfctl", "-E"])
            return None
        if self.system == "Windows":
            for cmd in windows_commands(ips):
                code, out = self.runner.run(cmd)
                if code != 0 and "delete" not in cmd:
                    return f"netsh: {out.strip()[:200]}"
            return None
        return f"unsupported OS {self.system}"

    def report(self):
        """Status entries to send to the console (console rules only)."""
        ids = {r["id"] for r in self.console_rules}
        return [{"id": rid, **st} for rid, st in self.status.items()
                if rid in ids or st.get("state") in ("removed", "rejected") and not rid.startswith("ar:")]

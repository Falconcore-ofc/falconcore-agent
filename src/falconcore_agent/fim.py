"""File integrity monitoring (FIM), like OSSEC/Wazuh syscheck.

Watches system configuration, system binaries and the user's shell/SSH files. The first
run records a baseline (size, modification time, permissions, owner, SHA-256); later
runs report files that were added, changed, deleted, or whose permissions or owner
changed. Files are only re-hashed when their size or mtime changed, so a run is cheap.

A burst of changes (a package upgrade) is reported as one summary finding instead of
hundreds, with the first 50 paths in its details.
"""

import hashlib
import json
import os
import platform
import stat
import time

from .detection import Finding

HOME = os.path.expanduser("~")

PATHS = {
    "Linux": ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/boot",
              "/root/.ssh"],
    "Darwin": ["/private/etc", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin",
               "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library/StartupItems"],
    "Windows": [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc"),
                os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs\StartUp")],
}
USER_FILES = [".ssh", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv",
              ".config/fish/config.fish", ".gitconfig", ".npmrc", ".pypirc", ".netrc"]
# Noisy files that change on their own
IGNORE = ("/etc/mtab", "/etc/adjtime", "/etc/resolv.conf", "/etc/ld.so.cache", "/etc/.pwd.lock",
          "/etc/machine-id", "/private/etc/resolv.conf", "/etc/cups/subscriptions.conf",
          "/etc/cups/printers.conf", "/etc/aliases.db", "/private/etc/aliases.db")
IGNORE_SUFFIX = (".swp", ".lock", "~", ".tmp", ".bak", ".dpkg-old", ".dpkg-new", ".cache")
HIGH_RISK = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d", "/etc/hosts",
             "/etc/ld.so.preload", "/etc/pam.d", "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.",
             "/etc/profile", "/etc/bash.bashrc", "/etc/rc.local", "/private/etc/sudoers", "/private/etc/hosts",
             "authorized_keys", "/root/.ssh", "/Library/LaunchDaemons", r"drivers\etc\hosts")
BINARY_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/opt/homebrew/bin/")
BURST = 25          # more changes than this in one run -> one summary finding
MAX_FILES = 60000
MAX_HASH_BYTES = 50 * 1024 * 1024


def default_paths(system=None, home=HOME):
    system = system or platform.system()
    paths = list(PATHS.get(system, PATHS["Linux"]))
    paths += [os.path.join(home, f) for f in USER_FILES]
    return paths


def _sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


def snapshot(roots, previous=None, max_files=MAX_FILES):
    """{path: [size, mtime_ns, mode, uid, sha256]} for regular files and symlinks under roots."""
    previous = previous or {}
    out = {}

    def add(p):
        if p in IGNORE or p.endswith(IGNORE_SUFFIX) or len(out) >= max_files:
            return
        try:
            st = os.lstat(p)
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(p)
            except OSError:
                target = ""
            out[p] = [0, st.st_mtime_ns, st.st_mode, st.st_uid, "link:" + target]
            return
        if not stat.S_ISREG(st.st_mode):
            return
        old = previous.get(p)
        if old and old[0] == st.st_size and old[1] == st.st_mtime_ns:
            digest = old[4]
        else:
            digest = _sha256(p) if st.st_size <= MAX_HASH_BYTES else f"size:{st.st_size}"
            if digest is None:
                return  # unreadable without root (e.g. /etc/shadow): skip rather than flap
        out[p] = [st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, digest]

    for root in roots:
        if os.path.isfile(root) or os.path.islink(root):
            add(root)
            continue
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", "node_modules")]
            for n in filenames:
                add(os.path.join(dirpath, n))
            if len(out) >= max_files:
                break
    return out


def diff(old, new):
    """[(change, path, before, after)] with change in added|modified|deleted|permissions|owner."""
    changes = []
    for p, v in new.items():
        o = old.get(p)
        if o is None:
            changes.append(("added", p, None, v))
        elif o[4] != v[4]:
            changes.append(("modified", p, o, v))
        elif o[2] != v[2]:
            changes.append(("permissions", p, o, v))
        elif o[3] != v[3]:
            changes.append(("owner", p, o, v))
    for p, o in old.items():
        if p not in new:
            changes.append(("deleted", p, o, None))
    return sorted(changes, key=lambda c: c[1])


def severity_for(change, path, before, after):
    if any(h in path for h in HIGH_RISK):
        return "high"
    if path.startswith(BINARY_DIRS):
        if change in ("modified", "added") and after and after[2] & (stat.S_ISUID | stat.S_ISGID):
            return "high"
        return "medium"
    if change == "permissions" and after and after[2] & 0o002:
        return "high"  # became world-writable
    return "medium" if path.startswith(HOME) else "low"


def _describe(change, before, after):
    d = {"change": change}
    if before:
        d.update(size_before=before[0], mode_before=oct(stat.S_IMODE(before[2])), sha256_before=before[4])
    if after:
        d.update(size_after=after[0], mode_after=oct(stat.S_IMODE(after[2])), sha256_after=after[4], uid=after[3])
    return d


class IntegrityMonitor:
    def __init__(self, state_path, paths=None, interval_hours=1, extra_ignore=()):
        self.state_path = state_path
        self.paths = [os.path.expanduser(p) for p in (paths or default_paths())]
        self.interval = max(0.25, float(interval_hours)) * 3600
        self.extra_ignore = tuple(extra_ignore)
        self.baseline = None
        self.last_run = 0.0
        self.baseline_roots = None
        try:
            with open(state_path) as f:
                d = json.load(f)
            self.baseline = d.get("files")
            self.last_run = float(d.get("last_run", 0))
            self.baseline_roots = d.get("roots")
        except (OSError, ValueError):
            pass

    def due(self, now=None):
        return (now or time.time()) - self.last_run >= self.interval

    def _save(self, files):
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"last_run": self.last_run, "files": files, "roots": self.paths}, f)
        os.replace(tmp, self.state_path)

    def run(self, now=None):
        """Returns (findings, scan-run record)."""
        started = now or time.time()
        current = snapshot(self.paths, self.baseline)
        findings = []
        first = self.baseline is None
        # paths added since the baseline (a compliance module turned on, say) are baselined, not reported
        new_roots = [] if first or self.baseline_roots is None else \
            [r for r in self.paths if r not in self.baseline_roots]
        changes = [] if first else [c for c in diff(self.baseline, current)
                                     if not any(c[1].startswith(i) for i in self.extra_ignore)
                                     and not (c[0] == "added" and any(c[1] == r or c[1].startswith(r.rstrip("/") + "/")
                                                                      for r in new_roots))]
        if len(changes) > BURST:
            high = [c for c in changes if severity_for(*c) == "high"]
            for c in high[:BURST]:
                findings.append(self._finding(c, started))
            counts = {}
            for c in changes:
                counts[c[0]] = counts.get(c[0], 0) + 1
            findings.append(Finding(
                kind="file", rule="fim.bulk_change", severity="medium",
                title=f"{len(changes)} monitored system files changed (" +
                      ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) + "); likely a software update",
                key=f"fim.bulk_change:{int(started)}",
                details={"category": "file_integrity", "counts": counts,
                         "paths": [f"{c[0]}: {c[1]}" for c in changes[:50]]}))
        else:
            findings = [self._finding(c, started) for c in changes]
        self.baseline = current
        self.last_run = started
        self._save(current)
        self.baseline_roots = list(self.paths)
        rec = {"kind": "file_integrity", "trigger": "baseline" if first else "scheduled", "startedAt": started,
               "finishedAt": time.time(), "engine": "fim", "scanned": len(current), "detections": len(changes),
               "error": None, "details": {"paths": self.paths[:40], "baseline": first}}
        return findings, rec

    def _finding(self, c, started):
        change, path, before, after = c
        sev = severity_for(change, path, before, after)
        digest = (after or before)[4]
        return Finding(
            kind="file", rule=f"fim.{change}", severity=sev,
            title=f"File integrity: {path} {change}",
            key=f"fim.{change}:{path}:{digest}",
            details={"path": path, "category": "file_integrity", **_describe(change, before, after)})

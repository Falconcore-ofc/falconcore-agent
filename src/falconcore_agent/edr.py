"""EDR persistence monitoring: things set to run automatically at login or boot.

Malware almost always installs persistence. This module lists every autostart item
(macOS LaunchAgents/LaunchDaemons, Linux systemd units, autostart entries and crontabs,
Windows Run keys and Startup folders), remembers a baseline on the first scan, and
reports:
  * edr.persistence_new         a new autostart item appeared since the baseline (medium)
  * edr.persistence_suspicious  an autostart item runs a program from a temp, Downloads
                                or hidden folder (high, reported even on the first scan)
"""

import glob
import hashlib
import json
import os
import platform
import plistlib
import re
import subprocess
import time

from .detection import Finding

SUSPICIOUS_DIRS = re.compile(r"(^|[\\/])(tmp|temp|downloads|\.[^\\/]+)[\\/]|^/private/tmp/|^/var/tmp/|^/dev/shm/", re.I)
# Hidden folders that legitimately hold autostart programs
ALLOWED_HIDDEN = re.compile(r"[\\/]\.(local|config|cargo|nvm|pyenv|rbenv|volta|bun|deno|docker|orbstack|colima)[\\/]", re.I)


def _item(kind, location, name, program):
    program = (program or "").strip()
    ident = hashlib.sha256(f"{location}|{program}".encode()).hexdigest()[:16]
    return {"kind": kind, "location": location, "name": name, "program": program, "id": ident}


def macos_items(home):
    out = []
    for d in (os.path.join(home, "Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
        for p in sorted(glob.glob(os.path.join(d, "*.plist"))):
            try:
                with open(p, "rb") as f:
                    pl = plistlib.load(f)
                args = pl.get("ProgramArguments") or []
                prog = pl.get("Program") or (args[0] if args else "")
                cmd = " ".join([prog] + [str(a) for a in args[1:]]) if prog else ""
                out.append(_item("launchd", p, pl.get("Label") or os.path.basename(p), cmd))
            except Exception:
                out.append(_item("launchd", p, os.path.basename(p), ""))
    return out


def linux_items(home):
    out = []
    for d in (os.path.join(home, ".config/autostart"), "/etc/xdg/autostart"):
        for p in sorted(glob.glob(os.path.join(d, "*.desktop"))):
            try:
                m = re.search(r"^Exec=(.*)$", open(p, errors="ignore").read(), re.M)
                out.append(_item("autostart", p, os.path.basename(p), m.group(1) if m else ""))
            except OSError:
                pass
    for d in (os.path.join(home, ".config/systemd/user"), "/etc/systemd/system"):
        for p in sorted(glob.glob(os.path.join(d, "*.service"))):
            try:
                m = re.search(r"^ExecStart=(.*)$", open(p, errors="ignore").read(), re.M)
                out.append(_item("systemd", p, os.path.basename(p), m.group(1) if m else ""))
            except OSError:
                pass
    try:
        cron = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5).stdout
        for line in cron.splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                cmd = " ".join(line.split()[5:]) if not line.startswith("@") else " ".join(line.split()[1:])
                out.append(_item("cron", "crontab", cmd[:60], cmd))
    except (OSError, subprocess.SubprocessError):
        pass
    for p in sorted(glob.glob("/etc/cron.d/*")):
        out.append(_item("cron", p, os.path.basename(p), ""))
    return out


def windows_items(home):
    out = []
    for hive in ("HKCU", "HKLM"):
        for key in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
            try:
                res = subprocess.run(["reg", "query", f"{hive}\\{key}"], capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                continue
            for line in res.stdout.splitlines():
                m = re.match(r"\s{4}(.+?)\s{4}REG_\w+\s{4}(.*)$", line)
                if m:
                    out.append(_item("run-key", f"{hive}\\{key}", m.group(1), m.group(2)))
    startup = [os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
               os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")]
    for d in startup:
        for p in sorted(glob.glob(os.path.join(d, "*"))):
            if not p.lower().endswith("desktop.ini"):
                out.append(_item("startup-folder", d, os.path.basename(p), p))
    return out


def list_persistence(system=None, home=None):
    system = system or platform.system()
    home = home or os.path.expanduser("~")
    return {"Darwin": macos_items, "Windows": windows_items}.get(system, linux_items)(home)


def is_suspicious(program):
    exe = program.split(" ")[0] if program else ""
    if not exe:
        return False
    if ALLOWED_HIDDEN.search(exe):
        return False
    return bool(SUSPICIOUS_DIRS.search(exe))


class PersistenceMonitor:
    def __init__(self, state_path):
        self.state_path = state_path
        self.baseline = None
        try:
            with open(state_path) as f:
                self.baseline = json.load(f).get("baseline")
        except (OSError, ValueError):
            pass

    def _save(self, items):
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"baseline": items}, f)
        os.replace(tmp, self.state_path)

    NEW_WINDOW = 7 * 24 * 3600  # an item counts as "new" for a week, then joins the baseline

    def scan(self, items=None, now=None):
        """Findings for this scan. The first scan records a baseline and reports only suspicious
        items. Later, each item not in the baseline is reported as new for NEW_WINDOW seconds
        (the agent's de-duplication sends it once, then again only after the re-alert period)."""
        now = now or time.time()
        items = items if items is not None else list_persistence()
        first_run = self.baseline is None
        seen = {i["id"]: i.get("first_seen", 0) for i in (self.baseline or [])}
        findings = []
        for it in items:
            first_seen = seen.get(it["id"])
            if first_seen is None:
                first_seen = 0 if first_run else now
                seen[it["id"]] = first_seen
            it["first_seen"] = first_seen
            details = {"category": "persistence", "kind": it["kind"], "location": it["location"], "name": it["name"], "program": it["program"][:500]}
            if is_suspicious(it["program"]):
                findings.append(Finding(
                    kind="file", rule="edr.persistence_suspicious", severity="high",
                    title=f"Autostart item runs from a temp, Downloads or hidden folder: {it['name']}",
                    key=f"edr.persistence_suspicious:{it['id']}", details=details))
            elif first_seen and now - first_seen < self.NEW_WINDOW:
                findings.append(Finding(
                    kind="file", rule="edr.persistence_new", severity="medium",
                    title=f"New autostart item: {it['name']} ({it['kind']})",
                    key=f"edr.persistence_new:{it['id']}", details=details))
        self.baseline = items
        self._save(items)
        return findings

"""Device compliance posture: disk encryption, antivirus, auto-updates, screen lock,
password manager and firewall, plus macOS Gatekeeper/SIP.

These are the device checks compliance tools such as Drata ask for (HDD_ENCRYPTION,
ANTIVIRUS, AUTO_UPDATES, LOCK_SCREEN, PASSWORD_MANAGER). Every check runs read-only
OS commands with a timeout and never needs admin rights. A check that cannot be
determined reports status "unknown" with the reason, never a guess.

Parsers are pure functions so they can be unit-tested on any OS.
"""

import glob
import os
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"
MAX_LOCK_SECONDS = 15 * 60  # common policy: screen locks within 15 minutes of idle


def check(status, detail, **extra):
    d = {"status": status, "detail": detail}
    d.update(extra)
    return d


def run(cmd, timeout=15):
    """Run a command; return (returncode, stdout+stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def powershell(script, timeout=20):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


# --------------------------------------------------------------------------- parsers (pure)

def parse_fdesetup(out):
    o = out.lower()
    if "filevault is on" in o:
        return check(PASS, "FileVault is on")
    if "encryption in progress" in o:
        return check(FAIL, "FileVault encryption is still in progress")
    if "filevault is off" in o:
        return check(FAIL, "FileVault is off")
    return check(UNKNOWN, f"Could not read FileVault status: {out.strip()[:120]}")


def parse_socketfilterfw(out):
    o = out.lower()
    if "enabled" in o and "disabled" not in o:
        return check(PASS, "macOS application firewall is on")
    if "disabled" in o:
        return check(FAIL, "macOS application firewall is off")
    return check(UNKNOWN, f"Could not read firewall state: {out.strip()[:120]}")


def parse_sysadminctl_screenlock(out, idle_seconds):
    """`sysadminctl -screenLock status` prints e.g. 'screenLock delay is immediate',
    'screenLock delay is 300 seconds' or 'screenLock is off'."""
    o = out.lower()
    if "screenlock is off" in o:
        return check(FAIL, "Password after sleep or screen saver is off", lockSeconds=None)
    m = re.search(r"screenlock delay is (immediate|(\d+) seconds?)", o)
    if not m:
        return check(UNKNOWN, f"Could not read screen lock setting: {out.strip()[:120]}", lockSeconds=None)
    delay = 0 if m.group(1) == "immediate" else int(m.group(2))
    if idle_seconds is None:
        # Screen saver idle time unknown: judge on the password delay alone.
        total = delay
        detail = f"Password required {'immediately' if delay == 0 else f'{delay}s'} after sleep or screen saver"
    else:
        if idle_seconds == 0:
            return check(FAIL, "Screen saver and display sleep are set to never, so the screen never locks on idle", lockSeconds=None)
        total = idle_seconds + delay
        detail = f"Locks after {total // 60} min idle"
    status = PASS if total <= MAX_LOCK_SECONDS else FAIL
    if status == FAIL:
        detail += f"; must be {MAX_LOCK_SECONDS // 60} min or less"
    return check(status, detail, lockSeconds=total)


def parse_macos_softwareupdate(values):
    """values: dict of com.apple.SoftwareUpdate keys -> '0'/'1' or None when unset.
    Unset keys mean the macOS default, which is on."""
    on = lambda k: values.get(k) in (None, "1", "true", "TRUE")
    if not on("AutomaticCheckEnabled"):
        return check(FAIL, "Automatic update checks are off")
    if not (on("CriticalUpdateInstall") or on("AutomaticallyInstallMacOSUpdates")):
        return check(FAIL, "Security updates are not installed automatically")
    return check(PASS, "Checks for updates and installs security updates automatically")


def parse_bitlocker_protection(value):
    """Shell.Application System.Volume.BitLockerProtection: 1 on, 3 on (unlocked), 5 on (locked),
    2 off, 4 encrypting, 6 off; empty when BitLocker isn't available."""
    v = (value or "").strip()
    if v in ("1", "3", "5"):
        return check(PASS, "BitLocker is on for C:")
    if v == "4":
        return check(FAIL, "BitLocker is still encrypting C:")
    if v in ("0", "2", "6"):
        return check(FAIL, "BitLocker is off for C:")
    return check(UNKNOWN, "BitLocker status not available (Windows Home has no BitLocker)")


def parse_netsh_firewall(out):
    states = re.findall(r"State\s+(ON|OFF)", out, re.I)
    if not states:
        return check(UNKNOWN, "Could not read Windows Firewall state")
    if all(s.upper() == "ON" for s in states):
        return check(PASS, "Windows Firewall is on for all profiles")
    return check(FAIL, f"Windows Firewall is off for {sum(s.upper() == 'OFF' for s in states)} profile(s)")


def parse_clamav_version(out):
    """'ClamAV 1.4.1/27480/Mon Dec  8 08:24:01 2026' -> (version, db_version, datetime|None)."""
    m = re.search(r"ClamAV\s+([\d.]+)(?:/(\d+)/(.+))?", out)
    if not m:
        return None, None, None
    when = None
    if m.group(3):
        try:
            when = datetime.strptime(" ".join(m.group(3).split()), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            when = None
    return m.group(1), m.group(2), when


# --------------------------------------------------------------------------- password managers

PASSWORD_MANAGERS = {
    # display name: (macOS app names, Windows/Linux install markers)
    "1Password": (["1Password.app", "1Password 7.app", "1Password 8.app"], ["1Password", "1password"]),
    "Bitwarden": (["Bitwarden.app"], ["Bitwarden", "bitwarden"]),
    "LastPass": (["LastPass.app"], ["LastPass", "lastpass"]),
    "Dashlane": (["Dashlane.app"], ["Dashlane", "dashlane"]),
    "Keeper": (["Keeper Password Manager.app"], ["Keeper Password Manager", "keeper"]),
    "KeePassXC": (["KeePassXC.app"], ["KeePassXC", "keepassxc"]),
    "Proton Pass": (["Proton Pass.app"], ["Proton Pass", "proton-pass"]),
    "NordPass": (["NordPass.app"], ["NordPass", "nordpass"]),
    "Enpass": (["Enpass.app"], ["Enpass", "enpass"]),
    "RoboForm": (["RoboForm.app"], ["RoboForm", "roboform"]),
}


def detect_password_managers(system=None):
    system = system or platform.system()
    found = []
    home = os.path.expanduser("~")
    if system == "Darwin":
        roots = ["/Applications", os.path.join(home, "Applications")]
        for name, (apps, _) in PASSWORD_MANAGERS.items():
            if any(os.path.exists(os.path.join(r, a)) for r in roots for a in apps):
                found.append(name)
        # macOS 15+ ships Apple's Passwords app (iCloud Keychain)
        if os.path.exists("/System/Applications/Passwords.app"):
            found.append("Apple Passwords")
    elif system == "Windows":
        roots = [os.environ.get(k, "") for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
        for name, (_, markers) in PASSWORD_MANAGERS.items():
            if any(r and os.path.isdir(os.path.join(r, m)) for r in roots for m in markers):
                found.append(name)
    else:
        bins = ["/usr/bin", "/usr/local/bin", "/opt", "/snap/bin", os.path.join(home, ".local/bin"),
                "/var/lib/flatpak/app", os.path.join(home, ".local/share/flatpak/app")]
        for name, (_, markers) in PASSWORD_MANAGERS.items():
            for m in markers:
                if any(os.path.exists(os.path.join(b, m)) for b in bins) or shutil.which(m.lower()):
                    found.append(name)
                    break
    return found


# --------------------------------------------------------------------------- antivirus

KNOWN_AV_MAC_APPS = {
    "CrowdStrike Falcon": ["/Applications/Falcon.app"],
    "SentinelOne": ["/Applications/SentinelOne/SentinelOne Extensions.app", "/Library/Sentinel"],
    "Sophos": ["/Applications/Sophos/Sophos Endpoint.app", "/Applications/Sophos Endpoint.app"],
    "Microsoft Defender": ["/Applications/Microsoft Defender.app"],
    "Malwarebytes": ["/Applications/Malwarebytes.app"],
    "Bitdefender": ["/Applications/Bitdefender/Endpoint Security for Mac.app", "/Applications/Bitdefender Antivirus for Mac.app"],
    "ESET": ["/Applications/ESET Endpoint Security.app", "/Applications/ESET Cyber Security.app"],
    "Jamf Protect": ["/Applications/JamfProtect.app"],
    "Norton": ["/Applications/Norton 360.app"],
    "Avast": ["/Applications/Avast.app"],
    "Intego": ["/Applications/VirusBarrier.app"],
}


def clamav_status(max_db_age_days=7):
    """Is ClamAV installed with fresh signatures? Returns a dict, never raises."""
    exe = find_clamav()
    if not exe:
        return {"installed": False}
    # clamscan reads the signature database directly; clamdscan needs a configured clamd
    plain = exe.replace("clamdscan", "clamscan")
    code, out = run([plain if os.path.exists(plain) else exe, "--version"], timeout=20)
    version, db, when = parse_clamav_version(out)
    age = None
    if when:
        age = max(0, (datetime.now(timezone.utc) - when).days)
    return {"installed": True, "path": exe, "version": version, "dbVersion": db,
            "signaturesDate": when.isoformat() if when else None, "signaturesAgeDays": age,
            "fresh": age is not None and age <= max_db_age_days}


def find_clamav():
    for name in ("clamdscan", "clamscan"):
        p = shutil.which(name)
        if p:
            return p
        for d in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", r"C:\Program Files\ClamAV"):
            c = os.path.join(d, name + (".exe" if platform.system() == "Windows" else ""))
            if os.path.exists(c):
                return c
    return None


def antivirus_check(system, clam=None, max_db_age_days=7):
    clam = clam if clam is not None else clamav_status(max_db_age_days)
    products, stale = [], None
    if clam.get("installed"):
        if clam.get("fresh"):
            products.append(f"ClamAV {clam.get('version')} (signatures {clam.get('signaturesAgeDays')} day(s) old)")
        else:
            age = clam.get("signaturesAgeDays")
            stale = (f"ClamAV is installed but its signatures are {age} days old; run freshclam" if age is not None
                     else "ClamAV is installed but its signature date can't be read; run freshclam")
    if system == "Darwin":
        for name, paths in KNOWN_AV_MAC_APPS.items():
            if any(os.path.exists(p) for p in paths):
                products.append(name)
        if products:
            return check(PASS, ", ".join(products), products=products, clamav=clam)
        return check(FAIL, stale or "No antivirus found. Install ClamAV (brew install clamav) or an endpoint AV. "
                           "Built-in XProtect alone is not counted.", products=[], clamav=clam)
    if system == "Windows":
        code, out = powershell(
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | "
            "ForEach-Object { $_.displayName + '|' + $_.productState }")
        for line in out.splitlines():
            if "|" not in line:
                continue
            name, state = line.rsplit("|", 1)
            try:
                st = int(state.strip())
            except ValueError:
                continue
            enabled = (st >> 12) & 0xF in (1, 3)        # scanner on
            uptodate = (st >> 4) & 0xF == 0              # definitions current
            if enabled:
                products.append(name.strip() + ("" if uptodate else " (definitions out of date)"))
        good = [p for p in products if "out of date" not in p]
        if good:
            return check(PASS, ", ".join(products), products=products, clamav=clam)
        if products:
            return check(FAIL, ", ".join(products), products=products, clamav=clam)
        return check(FAIL if code == 0 else UNKNOWN, stale or "No active antivirus reported by Windows Security Center",
                     products=[], clamav=clam)
    # Linux
    if products:
        return check(PASS, ", ".join(products), products=products, clamav=clam)
    return check(FAIL, stale or "No antivirus found. Install ClamAV (apt install clamav clamav-daemon).", products=[], clamav=clam)


# --------------------------------------------------------------------------- per-OS collectors

def _defaults(domain, key, current_host=False):
    cmd = ["defaults"] + (["-currentHost"] if current_host else []) + ["read", domain, key]
    code, out = run(cmd, timeout=5)
    return out.strip() if code == 0 else None


def parse_pmset_displaysleep(out):
    """`pmset -g` line ' displaysleep         30' -> 1800 seconds; 0 means never."""
    m = re.search(r"^\s*displaysleep\s+(\d+)", out, re.M)
    return int(m.group(1)) * 60 if m else None


def macos_idle_seconds():
    """Seconds of inactivity before the screen saver starts or the display sleeps, whichever is
    first. Either one locks the Mac when a password is required. None if neither ever happens."""
    times = []
    idle = _defaults("com.apple.screensaver", "idleTime", current_host=True)
    if idle and idle.isdigit() and int(idle) > 0:
        times.append(int(idle))
    ds = parse_pmset_displaysleep(run(["pmset", "-g"])[1])
    if ds:
        times.append(ds)
    return min(times) if times else 0


def collect_macos():
    c = {}
    c["diskEncryption"] = parse_fdesetup(run(["fdesetup", "status"])[1])
    c["firewall"] = parse_socketfilterfw(run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])[1])
    keys = ["AutomaticCheckEnabled", "CriticalUpdateInstall", "AutomaticallyInstallMacOSUpdates"]
    vals = {k: _defaults("/Library/Preferences/com.apple.SoftwareUpdate", k) for k in keys}
    c["autoUpdates"] = parse_macos_softwareupdate(vals)
    c["screenLock"] = parse_sysadminctl_screenlock(run(["sysadminctl", "-screenLock", "status"])[1], macos_idle_seconds())
    code, out = run(["spctl", "--status"])
    c["gatekeeper"] = check(PASS, "Gatekeeper is on") if "assessments enabled" in out else \
        check(FAIL, "Gatekeeper is off") if "disabled" in out else check(UNKNOWN, out.strip()[:120])
    code, out = run(["csrutil", "status"])
    c["sip"] = check(PASS, "System Integrity Protection is on") if "enabled" in out.lower() and "disabled" not in out.lower() \
        else check(FAIL, "System Integrity Protection is off") if "disabled" in out.lower() else check(UNKNOWN, out.strip()[:120])
    return c


def collect_windows():
    c = {}
    code, out = powershell("(New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')")
    c["diskEncryption"] = parse_bitlocker_protection(out)
    c["firewall"] = parse_netsh_firewall(run(["netsh", "advfirewall", "show", "allprofiles", "state"])[1])
    code, out = powershell(
        "$p='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'; "
        "if (Test-Path $p) { (Get-ItemProperty $p).NoAutoUpdate } else { '' }")
    c["autoUpdates"] = check(FAIL, "Automatic Updates are turned off by policy (NoAutoUpdate=1)") if out.strip() == "1" \
        else check(PASS, "Windows Update installs updates automatically")
    code, out = powershell(
        "$d=Get-ItemProperty 'HKCU:\\Control Panel\\Desktop'; "
        "'{0}|{1}|{2}' -f $d.ScreenSaveActive,$d.ScreenSaverIsSecure,$d.ScreenSaveTimeOut; "
        "(powercfg /query SCHEME_CURRENT SUB_VIDEO VIDEOIDLE | Select-String 'Current AC Power Setting Index').ToString()")
    lines = [l for l in out.splitlines() if l.strip()]
    lock = None
    if lines and lines[0].count("|") == 2:
        active, secure, timeout = lines[0].split("|")
        if active.strip() == "1" and secure.strip() == "1" and timeout.strip().isdigit():
            lock = int(timeout)
    if lock is None:
        # Windows 10/11 also lock on display-off when "require sign-in on wake" is set (the default)
        m = re.search(r"0x([0-9a-f]+)", out, re.I)
        if m and int(m.group(1), 16) > 0:
            lock = int(m.group(1), 16)
    if lock is None:
        c["screenLock"] = check(FAIL, "No idle screen lock found (screen saver with sign-in or display timeout)", lockSeconds=None)
    else:
        c["screenLock"] = check(PASS if lock <= MAX_LOCK_SECONDS else FAIL,
                                f"Locks after {lock // 60} min idle", lockSeconds=lock)
    return c


def collect_linux():
    c = {}
    code, src = run(["findmnt", "-no", "SOURCE", "/"])
    src = src.strip().split("[")[0]
    if code == 0 and src:
        code2, types = run(["lsblk", "-s", "-rno", "TYPE", src])
        if code2 == 0:
            c["diskEncryption"] = check(PASS, "Root filesystem is on a LUKS/dm-crypt volume") if "crypt" in types.split() \
                else check(FAIL, "Root filesystem is not encrypted")
    c.setdefault("diskEncryption", check(UNKNOWN, "Could not determine root filesystem encryption"))
    if shutil.which("ufw"):
        code, out = run(["ufw", "status"])
        if "inactive" in out:
            c["firewall"] = check(FAIL, "ufw is inactive")
        elif "active" in out:
            c["firewall"] = check(PASS, "ufw is active")
    if "firewall" not in c and shutil.which("firewall-cmd"):
        code, out = run(["firewall-cmd", "--state"])
        c["firewall"] = check(PASS, "firewalld is running") if out.strip() == "running" else check(FAIL, "firewalld is not running")
    c.setdefault("firewall", check(UNKNOWN, "No ufw or firewalld found (nftables/iptables rules need root to read)"))
    auto = None
    for f in glob.glob("/etc/apt/apt.conf.d/*"):
        try:
            if re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', open(f, errors="ignore").read()):
                auto = check(PASS, "unattended-upgrades is enabled")
        except OSError:
            pass
    if not auto and shutil.which("systemctl"):
        for timer in ("dnf-automatic-install.timer", "dnf-automatic.timer", "packagekit-offline-update.service"):
            if run(["systemctl", "is-enabled", timer])[1].strip() == "enabled":
                auto = check(PASS, f"{timer} is enabled")
                break
    c["autoUpdates"] = auto or check(FAIL, "No automatic updates found (unattended-upgrades or dnf-automatic)")
    if shutil.which("gsettings"):
        lock = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"])[1].strip()
        idle = run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"])[1].strip()
        m = re.search(r"(\d+)", idle)
        secs = int(m.group(1)) if m else None
        if lock == "true" and secs:
            c["screenLock"] = check(PASS if secs <= MAX_LOCK_SECONDS else FAIL, f"Locks after {secs // 60} min idle", lockSeconds=secs)
        elif lock in ("true", "false"):
            c["screenLock"] = check(FAIL, "GNOME screen lock is off or never idles", lockSeconds=None)
    c.setdefault("screenLock", check(UNKNOWN, "No desktop screen-lock setting found (headless or non-GNOME)", lockSeconds=None))
    return c


def device_info(system):
    info = {"platform": {"Darwin": "MACOS", "Windows": "WINDOWS"}.get(system, "LINUX"),
            "osVersion": platform.mac_ver()[0] if system == "Darwin" else platform.version() if system == "Windows" else platform.release(),
            "model": None, "serialNumber": None}
    if system == "Darwin":
        code, out = run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        m = re.search(r'"IOPlatformSerialNumber" = "([^"]+)"', out)
        info["serialNumber"] = m.group(1) if m else None
        code, out = run(["sysctl", "-n", "hw.model"])
        info["model"] = out.strip() or None
    elif system == "Windows":
        code, out = powershell("$b=Get-CimInstance Win32_BIOS; $c=Get-CimInstance Win32_ComputerSystem; $b.SerialNumber + '|' + $c.Model")
        if "|" in out:
            sn, model = out.strip().split("|", 1)
            info["serialNumber"], info["model"] = sn.strip() or None, model.strip() or None
    else:
        for f, k in (("/sys/class/dmi/id/product_serial", "serialNumber"), ("/sys/class/dmi/id/product_name", "model")):
            try:
                info[k] = open(f).read().strip() or None
            except OSError:
                pass
    return info


def collect_posture(max_db_age_days=7):
    """Collect every check for this device. Safe to call on any OS."""
    system = platform.system()
    try:
        checks = {"Darwin": collect_macos, "Windows": collect_windows}.get(system, collect_linux)()
    except Exception as e:  # never let posture collection crash the agent
        checks = {"error": check(UNKNOWN, f"Posture collection failed: {e}")}
    clam = clamav_status(max_db_age_days)
    checks["antivirus"] = antivirus_check(system, clam, max_db_age_days)
    pms = detect_password_managers(system)
    checks["passwordManager"] = check(PASS, ", ".join(pms), products=pms) if pms else \
        check(FAIL, "No password manager found (1Password, Bitwarden, Apple Passwords, ...)", products=[])
    core = ["diskEncryption", "antivirus", "autoUpdates", "screenLock", "passwordManager"]
    compliant = all(checks.get(k, {}).get("status") == PASS for k in core)
    return {"collectedAt": datetime.now(timezone.utc).isoformat(), "device": device_info(system),
            "checks": checks, "compliant": compliant}


def format_posture(p):
    icon = {PASS: "✅", FAIL: "❌", UNKNOWN: "❔"}
    names = {"diskEncryption": "Disk encryption", "antivirus": "Antivirus", "autoUpdates": "Auto-updates",
             "screenLock": "Screen lock", "passwordManager": "Password manager", "firewall": "Firewall",
             "gatekeeper": "Gatekeeper", "sip": "System Integrity Protection", "error": "Error"}
    d = p["device"]
    lines = [f"Device: {d.get('model') or '?'}  serial {d.get('serialNumber') or '?'}  {d['platform']} {d.get('osVersion') or ''}"]
    for k, v in p["checks"].items():
        lines.append(f"  {icon.get(v['status'], '?')} {names.get(k, k):<28} {v['detail']}")
    lines.append("Compliant: " + ("yes" if p["compliant"] else "no (the five core checks must all pass)"))
    return "\n".join(lines)

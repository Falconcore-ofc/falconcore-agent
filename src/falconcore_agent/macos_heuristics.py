"""macOS behavioral malware detection.

A user-space approximation of what commercial EDRs do on macOS: every running process
gets a risk score from independent signals, and only processes whose combined evidence
crosses a threshold are reported. One weak signal (say, an unsigned Homebrew binary)
never raises an alert by itself; unsigned + launched from Downloads + spawned by Word +
fetching a script with curl does.

Signals (weights in SIGNALS):
  code signature   unsigned, ad-hoc or invalid signature (checked with `codesign`, cached)
  location         running from temp, Downloads, a hidden folder or a mounted DMG
  provenance       downloaded from the internet (com.apple.quarantine) and not notarized
  tampering        executable deleted from disk while still running
  lineage          document/browser/mail app spawning a shell, script host or downloader
  command line     reverse shells, curl|sh, base64-decoded payloads, fake password prompts
                   (the AppleScript dialog trick used by Atomic/AMOS, Banshee, Cuckoo...)
  family names     names of known macOS stealers and backdoors

Limits, stated plainly: without Apple's Endpoint Security framework (a system extension
that needs an Apple-granted entitlement) there is no kernel-level event stream, so
short-lived processes between scans can be missed and file/keychain access isn't seen.
"""

import json
import os
import re
import subprocess

from .detection import Finding

SIGNALS = {
    "unsigned": 30,
    "adhoc_signed": 20,
    "invalid_signature": 50,
    "signature_changed": 25,
    "user_writable_location": 20,
    "temp_or_downloads": 25,
    "hidden_path": 20,
    "mounted_volume": 15,
    "quarantined_not_notarized": 25,
    "deleted_on_disk": 40,
    "office_or_browser_child": 45,
    "script_host_child_of_app": 20,
    "reverse_shell_cmdline": 70,
    "download_and_execute": 60,
    "encoded_payload": 40,
    "password_prompt_dialog": 75,
    "keychain_dump": 70,
    "known_family_name": 80,
}
SEVERITY_THRESHOLDS = [(80, "critical"), (60, "high"), (40, "medium")]

# Locations where package managers put ad-hoc/unsigned but legitimate binaries.
DEV_TOOL_PREFIXES = (
    "/opt/homebrew/", "/usr/local/cellar/", "/usr/local/opt/", "/usr/local/bin/", "/usr/local/lib/",
    "/opt/local/", "/nix/", "/applications/xcode", "/library/developer/",
)
DEV_TOOL_HOME_DIRS = (".nvm", ".pyenv", ".rbenv", ".cargo", ".rustup", ".volta", ".bun", ".deno", ".local",
                      ".asdf", ".sdkman", ".gradle", ".m2", ".npm", ".vscode", ".cursor", ".orbstack",
                      "library/application support/code", "library/caches", ".codeium", ".claude",
                      "library/developer/", "library/application support/claude/")
APPLE_PREFIXES = ("/system/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/library/apple/",
                  "/private/var/run/com.apple.security.cryptexd/", "/system/volumes/preboot/cryptexes/")

DOCUMENT_APPS = {"microsoft word", "microsoft excel", "microsoft powerpoint", "microsoft outlook", "pages",
                 "numbers", "keynote", "preview", "acrobat reader", "adobe acrobat", "textedit", "mail",
                 "safari", "google chrome", "firefox", "microsoft edge", "brave browser", "arc", "messages",
                 "telegram", "whatsapp", "discord", "zoom.us"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish"}
SCRIPT_HOSTS = {"osascript", "python", "python3", "perl", "ruby", "php", "node", "curl", "wget", "nc", "ncat",
                "socat", "openssl", "base64", "xattr", "launchctl", "security", "screencapture", "funzip"}

KNOWN_FAMILIES = {
    "amos", "atomicstealer", "atomic-stealer", "banshee", "cuckoo", "poseidon", "realst", "metastealer",
    "macstealer", "rustbucket", "kandykorn", "sugarloader", "hloader", "jokerspy", "xcsset", "shlayer",
    "bundlore", "adload", "pirrit", "silversparrow", "updateagent", "dazzlespy", "cloudmensis",
    "geacon", "rustdoor", "spectralblur", "cthulhustealer", "pureland", "frigidstealer", "macsync",
    "odyssey", "applejeus", "lazarusloader", "xloader", "jaskago", "activator",
}

REVERSE_SHELL = re.compile(r"/dev/tcp/|bash\s+-i\s+>&|\bnc(at)?\b.*\s-e\s|\bsocat\b.*exec:|mkfifo\s+/tmp/|"
                           r"python[0-9.]*\s+-c\s+.*socket.*(connect|subprocess)", re.I)
DOWNLOAD_EXEC = re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|z)?sh\b|(curl|wget)\b.*\s-o\s+/tmp/.*&&\s*(chmod|\./|/tmp/)|"
                           r"osascript\s+-e\s+.*do shell script\s+.*curl", re.I)
ENCODED = re.compile(r"base64\s+(-d|--decode|-D)|echo\s+[A-Za-z0-9+/=]{80,}|frombase64string", re.I)
PASSWORD_DIALOG = re.compile(r"display dialog.*(password|passcode|mot de passe|contrase)|hidden answer\s*(true)?", re.I)
KEYCHAIN_DUMP = re.compile(r"\bsecurity\b\s+(dump-keychain|find-generic-password\s+.*-w|find-internet-password\s+.*-w)|"
                           r"login\.keychain-db|chainbreaker", re.I)


def _tokens(s):
    return {t for t in re.split(r"[^a-z0-9\-]+", (s or "").lower()) if t}


# --------------------------------------------------------------------------- code signing

def parse_codesign_display(out):
    """Parse `codesign -dv --verbose=2` output."""
    info = {"signed": True, "adhoc": False, "team_id": None, "authority": None, "apple": False}
    if "code object is not signed" in out:
        return {**info, "signed": False}
    if re.search(r"Signature=adhoc|flags=0x\w+\((?:[^)]*,)?adhoc", out):
        info["adhoc"] = True
    m = re.search(r"^TeamIdentifier=(.+)$", out, re.M)
    if m and m.group(1).strip() != "not set":
        info["team_id"] = m.group(1).strip()
    auths = re.findall(r"^Authority=(.+)$", out, re.M)
    if auths:
        info["authority"] = auths[0].strip()
        info["apple"] = any(a.strip() in ("Software Signing", "Apple Mac OS Application Signing") for a in auths)
    return info


class SignatureCache:
    """codesign results keyed by path, invalidated when size or mtime change."""

    def __init__(self, path):
        self.path = path
        self.data = {}
        try:
            with open(path) as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            pass
        self.dirty = False

    def save(self):
        if not self.dirty:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)
        self.dirty = False

    def get(self, exe):
        try:
            st = os.stat(exe)
        except OSError:
            return None
        stamp = f"{st.st_size}:{int(st.st_mtime)}"
        hit = self.data.get(exe)
        if hit and hit.get("stamp") == stamp:
            return hit
        target = app_bundle(exe) or exe
        try:
            d = subprocess.run(["codesign", "-dv", "--verbose=2", target], capture_output=True, text=True, timeout=10)
            info = parse_codesign_display(d.stdout + d.stderr)
            # Full verification hashes the whole bundle (slow for big apps), so only do it where
            # tampering is plausible: no developer identity, or outside /Applications.
            if info["signed"] and (not info["team_id"] or not target.lower().startswith("/applications/")):
                v = subprocess.run(["codesign", "--verify", target], capture_output=True, text=True, timeout=20)
                info["valid"] = v.returncode == 0
            else:
                info["valid"] = None if info["signed"] else False
            info["quarantined"] = has_quarantine(target)
            if info["quarantined"] and info["signed"] and not info["apple"]:
                s = subprocess.run(["spctl", "--assess", "--type", "execute", target], capture_output=True, text=True, timeout=20)
                info["notarized"] = s.returncode == 0
            else:
                info["notarized"] = None
        except (OSError, subprocess.SubprocessError):
            return None
        info["stamp"] = stamp
        if len(self.data) > 5000:
            self.data.clear()
        self.data[exe] = info
        self.dirty = True
        return info


def app_bundle(exe):
    """'/Applications/Foo.app/Contents/MacOS/Foo' -> '/Applications/Foo.app' (sign checks the bundle)."""
    m = re.match(r"^(.*?\.app)/Contents/", exe)
    return m.group(1) if m else None


def has_quarantine(path):
    try:
        return "com.apple.quarantine" in (os.listxattr(path) if hasattr(os, "listxattr") else [])
    except OSError:
        return False


# --------------------------------------------------------------------------- scoring (pure)

def is_dev_tool_path(exe_l, home_l):
    if exe_l.startswith(DEV_TOOL_PREFIXES):
        return True
    rel = exe_l[len(home_l):].lstrip("/") if exe_l.startswith(home_l) else ""
    return any(rel.startswith(d) for d in DEV_TOOL_HOME_DIRS)


def score_process(name, exe, cmdline, parent_name, sig, exe_exists=True, home=None):
    """Return (score, [signals]) for one process. `sig` is the SignatureCache entry or None."""
    home_l = (home or os.path.expanduser("~")).lower().rstrip("/")
    exe_l = (exe or "").lower()
    cmd = " ".join(cmdline) if isinstance(cmdline, (list, tuple)) else (cmdline or "")
    name_l = (name or "").lower()
    parent_l = (parent_name or "").lower()
    signals = []

    def add(s):
        if s not in signals:
            signals.append(s)

    apple_path = exe_l.startswith(APPLE_PREFIXES)
    dev_tool = is_dev_tool_path(exe_l, home_l)

    if sig and not apple_path:
        if not sig.get("signed"):
            add("unsigned")
        elif sig.get("adhoc") and not dev_tool:
            add("adhoc_signed")
        if sig.get("signed") and sig.get("valid") is False and not dev_tool:
            # A developer-signed app that fails verification is usually mid-update; without a
            # developer identity it is far more likely to have been tampered with.
            add("signature_changed" if sig.get("team_id") else "invalid_signature")
        if sig.get("quarantined") and (not sig.get("signed") or sig.get("notarized") is False):
            add("quarantined_not_notarized")
        if dev_tool and "unsigned" in signals:
            signals.remove("unsigned")  # package-manager binaries are routinely unsigned

    if exe_l and not apple_path:
        if re.match(r"^(/private)?/(tmp|var/tmp|var/folders)/", exe_l) or exe_l.startswith(home_l + "/downloads/"):
            add("temp_or_downloads")
        elif exe_l.startswith("/volumes/"):
            add("mounted_volume")
        elif re.search(r"/\.[^/]+/", exe_l[len(home_l):] if exe_l.startswith(home_l) else exe_l) and not dev_tool:
            add("hidden_path")
        elif exe_l.startswith(home_l + "/") and not dev_tool and "/applications/" not in exe_l:
            add("user_writable_location")
        if os.path.basename(exe_l).startswith("."):
            add("hidden_path")
    if exe and not exe_exists:
        add("deleted_on_disk")

    child = os.path.basename(exe_l) or name_l
    if parent_l in DOCUMENT_APPS and (child in SHELLS or child.rstrip("0123456789.") in SCRIPT_HOSTS):
        add("office_or_browser_child")
    elif child in ("osascript", "curl") and parent_l and parent_l not in SHELLS and parent_l not in (
            "terminal", "iterm2", "launchd", "warp", "alacritty", "kitty", "ghostty", "code", "cursor"):
        add("script_host_child_of_app")

    if cmd:
        if REVERSE_SHELL.search(cmd):
            add("reverse_shell_cmdline")
        if DOWNLOAD_EXEC.search(cmd):
            add("download_and_execute")
        if ENCODED.search(cmd):
            add("encoded_payload")
        if "osascript" in cmd.lower() and PASSWORD_DIALOG.search(cmd):
            add("password_prompt_dialog")
        if KEYCHAIN_DUMP.search(cmd):
            add("keychain_dump")

    if (_tokens(name) | _tokens(os.path.basename(exe or "")) | _tokens(app_bundle(exe or "") or "")) & KNOWN_FAMILIES:
        add("known_family_name")

    score = min(100, sum(SIGNALS[s] for s in signals))
    return score, signals


def severity_for(score):
    for floor, sev in SEVERITY_THRESHOLDS:
        if score >= floor:
            return sev
    return None


SIGNAL_TEXT = {
    "unsigned": "not code-signed", "adhoc_signed": "ad-hoc signed (no developer identity)",
    "invalid_signature": "code signature is invalid or the binary was modified",
    "signature_changed": "developer signature no longer verifies (often an app updated while running)",
    "user_writable_location": "runs from your home folder", "temp_or_downloads": "runs from a temp or Downloads folder",
    "hidden_path": "runs from a hidden file or folder", "mounted_volume": "runs from a mounted disk image",
    "quarantined_not_notarized": "downloaded from the internet and not notarized by Apple",
    "deleted_on_disk": "its program file was deleted while it is running",
    "office_or_browser_child": "started by a document, mail or browser app",
    "script_host_child_of_app": "script host started by an app",
    "reverse_shell_cmdline": "command line looks like a reverse shell",
    "download_and_execute": "downloads and runs a script", "encoded_payload": "decodes an encoded payload",
    "password_prompt_dialog": "shows a fake password prompt (stealer technique)",
    "keychain_dump": "reads saved passwords from the keychain", "known_family_name": "name matches a known macOS malware family",
}


def process_finding(pid, name, exe, cmdline, parent_name, score, signals, sig=None):
    sev = severity_for(score)
    if not sev:
        return None
    why = "; ".join(SIGNAL_TEXT[s] for s in signals)
    return Finding(
        kind="process", rule="macos.behavior", severity=sev,
        title=f"Suspicious program {name} (risk {score}/100): {why}",
        key=f"macos.behavior:{(exe or name or '').lower()}",
        details={"category": "behavior", "pid": pid, "name": name, "exe": exe, "parent": parent_name, "score": score, "signals": signals,
                 "cmdline": (" ".join(cmdline) if isinstance(cmdline, (list, tuple)) else (cmdline or ""))[:300],
                 "team_id": (sig or {}).get("team_id"), "authority": (sig or {}).get("authority")},
    )


def scan(psutil_mod, cache):
    """Score every running process. Returns findings. Requires macOS and psutil."""
    findings = []
    home = os.path.expanduser("~")
    for proc in psutil_mod.process_iter(["pid", "name", "exe", "cmdline", "ppid"]):
        try:
            info = proc.info
            exe = info.get("exe") or ""
            name = info.get("name") or ""
            exe_l = exe.lower()
            parent = None
            try:
                parent = psutil_mod.Process(info.get("ppid")).name() if info.get("ppid") else None
            except Exception:
                parent = None
            sig = None
            if exe and not exe_l.startswith(APPLE_PREFIXES):
                sig = cache.get(exe)
            score, signals = score_process(name, exe, info.get("cmdline"), parent, sig,
                                           exe_exists=(not exe) or os.path.exists(exe), home=home)
            f = process_finding(info.get("pid"), name, exe, info.get("cmdline"), parent, score, signals, sig)
            if f:
                findings.append(f)
        except Exception:
            continue
    cache.save()
    return findings

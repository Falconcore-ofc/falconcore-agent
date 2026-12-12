"""Behavior analysis for Linux and Windows processes, and ransomware detection on every OS.

The macOS engine (macos_heuristics) scores processes using code signing and Gatekeeper
provenance. This module does the same kind of scoring for Linux and Windows from what the
agent can see without a kernel driver: where a program runs from, whether its file was
deleted or it runs from memory only, who started it, and what its command line does.
A process is reported once its combined score reaches 40.

Ransomware: the on-write watcher hands every batch of changed files to RansomwareWatch,
which flags a burst of rewritten files whose contents look encrypted (high entropy in
file types that are normally not compressed), files renamed to known ransomware
extensions, or ransom notes appearing. It names the processes that wrote the most data,
and can suspend them (`ransomware_action: "suspend"`).
"""

import math
import os
import platform
import re
import time

from .detection import Finding

SIGNALS = {
    "temp_or_downloads": 25, "hidden_path": 20, "deleted_on_disk": 40, "memfd_exec": 60,
    "document_app_child": 45, "reverse_shell": 70, "download_execute": 60, "encoded_payload": 40,
    "lolbin_download": 55, "shadow_copy_delete": 85, "log_clearing": 40, "credential_access": 70,
    "kernel_module_from_temp": 50, "defender_tamper": 70, "persistence_cmd": 30,
}
SIGNAL_TEXT = {
    "temp_or_downloads": "runs from a temp or Downloads folder", "hidden_path": "runs from a hidden folder",
    "deleted_on_disk": "its program file was deleted while running", "memfd_exec": "runs from memory only (memfd)",
    "document_app_child": "started by a document, browser or mail app",
    "reverse_shell": "command line looks like a reverse shell", "download_execute": "downloads and runs code",
    "encoded_payload": "runs an encoded payload", "lolbin_download": "abuses a built-in tool to fetch or run code",
    "shadow_copy_delete": "deletes backups / shadow copies (ransomware prep)", "log_clearing": "clears logs or shell history",
    "credential_access": "reads password stores or dumps credentials",
    "kernel_module_from_temp": "loads a kernel module from a temp folder",
    "defender_tamper": "disables antivirus or firewall", "persistence_cmd": "installs something to run at startup",
}
THRESHOLDS = [(80, "critical"), (60, "high"), (40, "medium")]

DOC_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe", "chrome.exe",
            "msedge.exe", "firefox.exe", "brave.exe", "thunderbird", "thunderbird.exe", "soffice.bin", "libreoffice",
            "evince", "okular", "firefox", "chrome", "chromium", "brave", "teams.exe", "slack.exe", "discord.exe",
            "zoom.exe", "onenote.exe", "mspub.exe", "wscript.exe", "explorer.exe:never"}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "wscript.exe",
          "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "python", "python3", "perl", "ruby", "curl",
          "wget", "certutil.exe", "bitsadmin.exe", "nc", "ncat", "socat"}

REVERSE_SHELL = re.compile(r"/dev/tcp/|bash\s+-i\s+>&|\bnc(at)?\b.*\s-e\s|\bsocat\b.*exec:|mkfifo\s+/tmp/|"
                           r"pty\.spawn|socket\.socket\(.*connect|Net\.Sockets\.TCPClient", re.I)
DOWNLOAD_EXEC = re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b|(curl|wget)\b.*-o\s*/(tmp|dev/shm)/\S+.*(chmod|&&\s*/)|"
                           r"IEX\s*\(|Invoke-Expression|DownloadString\(|DownloadFile\(|Invoke-WebRequest.*\|\s*iex|iwr\s.*\|\s*iex", re.I)
ENCODED = re.compile(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}|base64\s+(-d|--decode)|FromBase64String|"
                     r"echo\s+[A-Za-z0-9+/=]{80,}\s*\|", re.I)
LOLBIN = re.compile(r"certutil(\.exe)?\s.*-(urlcache|decode)|mshta(\.exe)?\s+(https?:|vbscript:|javascript:)|"
                    r"rundll32(\.exe)?\s.*javascript:|regsvr32(\.exe)?\s.*/i:https?:|bitsadmin(\.exe)?\s.*/transfer|"
                    r"msiexec(\.exe)?\s.*/q.*https?:|wmic(\.exe)?\s.*process\s+call\s+create|forfiles.*/c\s+cmd", re.I)
SHADOW_DELETE = re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|"
                           r"bcdedit(\.exe)?\s.*recoveryenabled\s+no|wbadmin(\.exe)?\s+delete\s+(catalog|backup)|"
                           r"Get-WmiObject\s+Win32_Shadowcopy.*Delete|tmutil\s+delete", re.I)
LOG_CLEAR = re.compile(r"wevtutil(\.exe)?\s+cl\b|Clear-EventLog|history\s+-c\b|unset\s+HISTFILE|"
                       r"rm\s+(-\w+\s+)*\S*\.bash_history|>\s*/var/log/(auth|secure|syslog)|journalctl\s+--vacuum", re.I)
CREDS = re.compile(r"mimikatz|sekurlsa|procdump(64)?(\.exe)?\s.*lsass|comsvcs(\.dll)?,?\s*MiniDump|"
                   r"reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cat\s+/etc/shadow|unshadow\b|"
                   r"lazagne|\.mozilla/firefox/.*logins\.json|Login Data", re.I)
KMOD_TEMP = re.compile(r"\b(insmod|modprobe)\b.*\s/(tmp|dev/shm|var/tmp)/", re.I)
DEFENDER = re.compile(r"Set-MpPreference\s.*-Disable\w+\s+\$?true|Add-MpPreference\s.*-ExclusionPath|"
                      r"netsh\s+(adv)?firewall\s+set\s.*state\s+off|sc(\.exe)?\s+(stop|config)\s+windefend|"
                      r"systemctl\s+(stop|disable)\s+(clamav|apparmor|auditd|ufw|firewalld)|setenforce\s+0|ufw\s+disable", re.I)
PERSIST = re.compile(r"schtasks(\.exe)?\s+/create|reg(\.exe)?\s+add\s+\S*\\Run\b|crontab\s+-|"
                     r"systemctl\s+--user\s+enable|New-Service|sc(\.exe)?\s+create", re.I)


def _lower(s):
    return (s or "").replace("\\", "/").lower()


def score_process(name, exe, cmdline, parent_name, exe_deleted=False, home=None, system=None):
    """Pure. Returns (score, [signal names])."""
    system = system or platform.system()
    home = _lower(home or os.path.expanduser("~"))
    exe_l, name_l, parent_l = _lower(exe), (name or "").lower(), (parent_name or "").lower()
    cmd = " ".join(cmdline) if isinstance(cmdline, (list, tuple)) else (cmdline or "")
    sig = []
    if exe_l:
        temp = ("/tmp/", "/var/tmp/", "/dev/shm/", "/appdata/local/temp/", "/windows/temp/", home + "/downloads/")
        if any(t in exe_l for t in temp):
            sig.append("temp_or_downloads")
        elif re.search(r"/\.[^/]+/", exe_l) and not re.search(r"/\.(local|cargo|nvm|pyenv|rbenv|volta|bun|deno|vscode|cursor|claude|cache/ms-playwright)/", exe_l):
            sig.append("hidden_path")
        if exe_l.startswith("/memfd:") or "memfd:" in exe_l:
            sig.append("memfd_exec")
    if exe_deleted:
        sig.append("deleted_on_disk")
    if parent_l in DOC_APPS and name_l in SHELLS:
        sig.append("document_app_child")
    for rx, s in ((REVERSE_SHELL, "reverse_shell"), (DOWNLOAD_EXEC, "download_execute"), (ENCODED, "encoded_payload"),
                  (LOLBIN, "lolbin_download"), (SHADOW_DELETE, "shadow_copy_delete"), (LOG_CLEAR, "log_clearing"),
                  (CREDS, "credential_access"), (KMOD_TEMP, "kernel_module_from_temp"), (DEFENDER, "defender_tamper"),
                  (PERSIST, "persistence_cmd")):
        if cmd and rx.search(cmd):
            sig.append(s)
    return min(100, sum(SIGNALS[s] for s in sig)), sig


def severity_for(score):
    for t, s in THRESHOLDS:
        if score >= t:
            return s
    return None


def process_finding(pid, name, exe, cmdline, parent_name, score, signals):
    sev = severity_for(score)
    if not sev:
        return None
    reasons = "; ".join(SIGNAL_TEXT[s] for s in signals)
    cmd = " ".join(cmdline) if isinstance(cmdline, (list, tuple)) else (cmdline or "")
    return Finding("process", "behavior.process", sev,
                   f"Suspicious behavior (score {score}): {name} {reasons}",
                   f"behavior.process:{exe or name}:{','.join(sorted(signals))}",
                   {"category": "behavior", "pid": pid, "name": name, "exe": exe, "cmdline": cmd[:500],
                    "parent": parent_name, "score": score, "signals": signals})


def scan(psutil, system=None):
    """Score every running process (Linux/Windows). Returns Findings."""
    system = system or platform.system()
    findings, parents = [], {}
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
        try:
            parents[p.info["pid"]] = p.info.get("name")
        except Exception:
            continue
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
        try:
            info = p.info
            exe = info.get("exe") or ""
            deleted = False
            if system == "Linux":
                try:
                    link = os.readlink(f"/proc/{info['pid']}/exe")
                    deleted = link.endswith(" (deleted)") and not link.startswith(("/usr/", "/opt/", "/snap/"))
                    exe = exe or link
                except OSError:
                    pass
            score, sig = score_process(info.get("name"), exe, info.get("cmdline"), parents.get(info.get("ppid")),
                                       exe_deleted=deleted, system=system)
            f = process_finding(info["pid"], info.get("name"), exe, info.get("cmdline"), parents.get(info.get("ppid")),
                                score, sig)
            if f:
                findings.append(f)
        except Exception:
            continue
    return findings


# --------------------------------------------------------------------------- ransomware

RANSOM_EXT = re.compile(r"\.(locked|encrypted|enc|crypt|crypted|cry|crypz|cerber\d?|locky|zepto|odin|thor|aesir|"
                        r"zzzzz|wncry|wnry|wcry|wncryt|ryk|ryuk|conti|lockbit|lockbit3|abcd|basta|blackcat|akira|"
                        r"royal|play|hive|clop|cl0p|babuk|phobos|eking|devos|djvu|stop|makop|rhysida|medusa|8base|"
                        r"id-[0-9a-f]{8}\.\[.*@.*\]\.\w+)$", re.I)
NOTE_NAMES = re.compile(r"(readme|read_me|how[_ -]?to[_ -]?(decrypt|restore|recover)|restore[_-]?(my|your)?[_-]?files|"
                        r"decrypt[_-]?(instructions|files)|_?recover[_-]?files|!!!|ransom|your[_-]?files[_-]?are)"
                        r".*\.(txt|html?|hta|rtf)$", re.I)
COMPRESSED = {".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".mp3",
              ".mp4", ".mov", ".m4a", ".mkv", ".avi", ".pdf", ".docx", ".xlsx", ".pptx", ".dmg", ".iso", ".zst",
              ".pkg", ".apk", ".jar", ".whl", ".woff", ".woff2", ".aac", ".ogg", ".flac", ".epub", ".pages", ".numbers",
              ".keynote", ".enc", ".gpg", ".age", ".tgz", ".lz4", ".br", ".cab", ".msi", ".odt", ".ods", ".odp"}


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def file_entropy(path, sample=65536):
    try:
        with open(path, "rb") as f:
            return entropy(f.read(sample))
    except OSError:
        return None


class RansomwareWatch:
    def __init__(self, window=120, min_files=30, entropy_threshold=7.6, ratio=0.6):
        self.window = window
        self.min_files = min_files
        self.entropy_threshold = entropy_threshold
        self.ratio = ratio
        self.events = []  # (time, path)

    def observe(self, paths, now=None, psutil=None):
        """Feed changed files; returns a Finding when the recent window looks like ransomware."""
        now = now or time.time()
        self.events = [(t, p) for t, p in self.events if now - t <= self.window] + [(now, p) for p in paths]
        recent = [p for _, p in self.events]
        notes = [p for p in recent if NOTE_NAMES.search(os.path.basename(p))]
        renamed = [p for p in recent if RANSOM_EXT.search(os.path.basename(p))]
        candidates = [p for p in recent if os.path.splitext(p)[1].lower() not in COMPRESSED]
        sample = candidates[:40]
        hot = [p for p in sample if (file_entropy(p) or 0) >= self.entropy_threshold]
        encrypted_burst = len(recent) >= self.min_files and sample and len(hot) / len(sample) >= self.ratio
        if not (encrypted_burst or len(renamed) >= 10 or (notes and len(recent) >= self.min_files)):
            return None
        writers = top_writers(psutil) if psutil else []
        reasons = []
        if encrypted_burst:
            reasons.append(f"{len(hot)}/{len(sample)} sampled files now look encrypted")
        if len(renamed) >= 10:
            reasons.append(f"{len(renamed)} files renamed to ransomware-style extensions")
        if notes:
            reasons.append(f"ransom note {os.path.basename(notes[0])}")
        self.events = []
        return Finding("file", "behavior.ransomware", "critical",
                       f"Possible ransomware: {len(recent)} files changed in {self.window}s ({'; '.join(reasons)})",
                       f"behavior.ransomware:{int(now // 600)}",
                       {"category": "behavior", "files_changed": len(recent), "sample": recent[:20],
                        "encrypted_sample": hot[:10], "notes": notes[:5], "renamed": renamed[:10],
                        "top_writers": writers})


def top_writers(psutil, n=3):
    """Processes that wrote the most bytes (needs io_counters; not available on macOS)."""
    out = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            io = p.io_counters()
            out.append((io.write_bytes, p.info["pid"], p.info.get("name"), p.info.get("exe")))
        except Exception:
            continue
    out.sort(reverse=True)
    return [{"pid": pid, "name": name, "exe": exe, "write_bytes": wb} for wb, pid, name, exe in out[:n]]


def suspend_pids(psutil, pids, protect=()):
    done = []
    for pid in pids:
        if pid in protect or pid in (0, 1, os.getpid()):
            continue
        try:
            psutil.Process(pid).suspend()
            done.append(pid)
        except Exception:
            continue
    return done

"""Detection rules for the FalconCore agent.

Everything here is a pure function over plain values (no psutil, no I/O) so it
can be unit-tested and reasoned about. Each rule returns a Finding or None.
"""

import ipaddress
import os
import platform
import re
from dataclasses import asdict, dataclass, field

SEVERITY_SCORES = {"low": 30, "medium": 60, "high": 80, "critical": 95}


@dataclass
class Finding:
    kind: str          # "process" | "network" | "file"
    rule: str          # stable rule id, e.g. "process.miner_name"
    severity: str      # low | medium | high | critical
    title: str         # one-line human message
    key: str           # dedup key: same key = same finding
    details: dict = field(default_factory=dict)

    @property
    def score(self):
        return SEVERITY_SCORES.get(self.severity, 50)

    def to_dict(self):
        d = asdict(self)
        d["score"] = self.score
        return d


# --------------------------------------------------------------------------- processes

# Whole-word names of well-known coin miners and RATs/keyloggers. Matched against
# name tokens, never as substrings, so "CSExattrCryptoService" or "MinerPortal"
# style system/app names do not trip them.
MINER_NAMES = {
    "xmrig", "xmr-stak", "xmrstak", "minerd", "cpuminer", "cgminer", "bfgminer",
    "ethminer", "nbminer", "t-rex", "trex", "lolminer", "phoenixminer", "nanominer",
    "gminer", "teamredminer", "srbminer", "ccminer", "nicehashminer", "kdevtmpfsi",
    "kinsing",
}
KEYLOGGER_NAMES = {"keylogger", "logkeys", "pykeylogger", "revealer", "ardamax", "refog"}

# Command-line indicators of mining (stratum pool protocol / miner-only flags).
MINER_CMDLINE = re.compile(r"stratum\+(tcp|ssl|tls)://|--donate-level|--randomx|\bnicehash\b|-a\s+(cryptonight|randomx|kawpow|ethash)\b", re.I)

# Executables running out of these folders are unusual for installed software.
def _user_dirs():
    home = os.path.expanduser("~")
    dirs = ["/tmp/", "/var/tmp/", "/dev/shm/", os.path.join(home, "Downloads") + os.sep]
    if platform.system() == "Windows":
        for env in ("TEMP", "TMP"):
            if os.environ.get(env):
                dirs.append(os.environ[env].rstrip("\\/") + os.sep)
        dirs.append(os.path.join(home, "Downloads") + os.sep)
    return [d.lower() for d in dirs]


TRUSTED_EXE_PREFIXES = (
    "/system/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/",
    "/library/apple/", "/applications/", "c:\\windows\\", "c:\\program files",
)


def _tokens(name):
    name = (name or "").lower()
    if name.endswith(".exe"):
        name = name[:-4]
    # split both with and without hyphens so "keylogger-test" and "xmr-stak" both match
    parts = set(re.split(r"[^a-z0-9]+", name)) | set(re.split(r"[^a-z0-9\-]+", name))
    return {t for t in parts if t} | {name}


def classify_process(name, exe=None, cmdline=None, pid=None, cpu_percent=0.0, temp_dirs=None):
    """Return a Finding for a suspicious process, or None."""
    exe_l = (exe or "").lower()
    cmd = " ".join(cmdline or []) if isinstance(cmdline, (list, tuple)) else (cmdline or "")
    toks = _tokens(name) | _tokens(os.path.basename(exe or ""))
    base = {"pid": pid, "name": name, "exe": exe, "cpu_percent": round(cpu_percent or 0, 1)}

    if toks & MINER_NAMES:
        return Finding("process", "process.miner_name", "high",
                       f"Known crypto-miner running: {name}",
                       f"process.miner_name:{name}:{exe_l}", base)
    if cmd and MINER_CMDLINE.search(cmd):
        return Finding("process", "process.miner_cmdline", "high",
                       f"Process using a mining pool: {name}",
                       f"process.miner_cmdline:{name}:{exe_l}", {**base, "cmdline": cmd[:200]})
    if toks & KEYLOGGER_NAMES:
        return Finding("process", "process.keylogger_name", "high",
                       f"Known keylogger running: {name}",
                       f"process.keylogger_name:{name}:{exe_l}", base)

    if exe_l and not exe_l.startswith(TRUSTED_EXE_PREFIXES):
        for d in (temp_dirs if temp_dirs is not None else _user_dirs()):
            if exe_l.startswith(d):
                return Finding("process", "process.runs_from_temp", "medium",
                               f"Program running from a temp/Downloads folder: {name}",
                               f"process.runs_from_temp:{exe_l}", base)
    return None


# --------------------------------------------------------------------------- network

# Remote ports with essentially no legitimate desktop use that are classic C2 / shell ports.
SUSPICIOUS_REMOTE_PORTS = {
    4444: "Metasploit default listener",
    1337: "common backdoor port",
    31337: "Back Orifice / backdoor port",
    6666: "IRC botnet C2", 6667: "IRC botnet C2", 6668: "IRC botnet C2", 6669: "IRC botnet C2",
    3333: "crypto-mining pool (stratum)",
    14444: "Monero mining pool", 14433: "Monero mining pool (TLS)",
    5555: "Android debug bridge / RAT",
}


def classify_connection(remote_ip, remote_port, local_port=None, pid=None, process_name=None):
    if not remote_ip or not remote_port:
        return None
    try:
        ip = ipaddress.ip_address(remote_ip.split("%")[0])
        if ip.is_loopback or ip.is_link_local or ip.is_multicast:
            return None
    except ValueError:
        pass
    reason = SUSPICIOUS_REMOTE_PORTS.get(int(remote_port))
    if not reason:
        return None
    sev = "high" if remote_port in (4444, 31337, 3333, 14444, 14433) else "medium"
    who = process_name or (f"pid {pid}" if pid else "unknown process")
    return Finding("network", "network.suspicious_port", sev,
                   f"{who} connected to {remote_ip}:{remote_port} ({reason})",
                   f"network.suspicious_port:{remote_ip}:{remote_port}:{process_name or ''}",
                   {"remote_addr": f"{remote_ip}:{remote_port}", "remote_ip": remote_ip,
                    "port": int(remote_port), "local_port": local_port, "pid": pid,
                    "process": process_name, "reason": reason})


# --------------------------------------------------------------------------- files

# Only formats the current OS will actually run: a Windows .exe on a Mac is not a threat to that Mac.
RISKY_EXTENSIONS = {
    "Windows": {".exe", ".scr", ".bat", ".cmd", ".com", ".vbs", ".vbe", ".ps1", ".hta", ".jar",
                ".msi", ".lnk", ".wsf", ".pif", ".js", ".jse"},
    "Darwin": {".jar", ".command", ".scpt", ".terminal"},
    "Linux": {".jar", ".run", ".appimage"},
}


def classify_download(path, sha256=None, size=None, os_name=None):
    """Executable-type files sitting in Downloads: low-severity, reported once."""
    ext = os.path.splitext(path)[1].lower()
    risky = RISKY_EXTENSIONS.get(os_name or platform.system(), RISKY_EXTENSIONS["Linux"])
    if ext not in risky:
        return None
    return Finding("file", "file.risky_download", "low",
                   f"Executable file in Downloads: {os.path.basename(path)}",
                   f"file.risky_download:{path}:{sha256 or ''}",
                   {"path": path, "sha256": sha256, "size": size, "extension": ext})


# --------------------------------------------------------------------------- exclusions

def load_ignores(config):
    """Normalise the user's exclusion settings from the agent config.

    ignore_rules      rule ids, e.g. ["file.risky_download"]
    ignore_processes  process names, case-insensitive, e.g. ["my-miner-test"]
    ignore_paths      folder or file paths; findings for files/programs under them are dropped
    ignore_remote     "ip", "ip:port" or ":port" entries for network findings
    """
    config = config or {}

    def norm_list(key):
        v = config.get(key) or []
        return [str(x).strip() for x in (v if isinstance(v, (list, tuple)) else [v]) if str(x).strip()]

    paths = []
    for p in norm_list("ignore_paths"):
        p = os.path.normcase(os.path.abspath(os.path.expanduser(p)))
        paths.append(p)
    return {
        "rules": {r.lower() for r in norm_list("ignore_rules")},
        "processes": {p.lower() for p in norm_list("ignore_processes")},
        "paths": paths,
        "remote": {r.lower() for r in norm_list("ignore_remote")},
    }


def _under(path, roots):
    if not path:
        return False
    p = os.path.normcase(os.path.abspath(os.path.expanduser(path)))
    return any(p == r or p.startswith(r.rstrip("\\/") + os.sep) for r in roots)


def is_ignored(finding, ignores):
    """True if the user's exclusions cover this finding."""
    if not ignores:
        return False
    if finding.rule.lower() in ignores["rules"]:
        return True
    d = finding.details or {}
    names = {str(d.get(k) or "").lower() for k in ("name", "process")} - {""}
    if names & ignores["processes"]:
        return True
    if ignores["paths"] and (_under(d.get("path"), ignores["paths"]) or _under(d.get("exe"), ignores["paths"])):
        return True
    if finding.kind == "network" and ignores["remote"]:
        ip, port = str(d.get("remote_ip") or "").lower(), d.get("port")
        if {ip, f"{ip}:{port}", f":{port}"} & ignores["remote"]:
            return True
    return False

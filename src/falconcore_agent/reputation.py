"""File reputation and risk scoring for files the agent has not seen before.

For new executables, scripts, installers, disk images and macro documents in the watched
folders (and the program files of suspicious processes) the agent:

  1. computes the SHA-256 locally,
  2. looks the hash up (never the file; nothing is uploaded) in
       CIRCL hashlookup   known-good software (NSRL and others); free, no key
       VirusTotal         70+ antivirus engines; needs `virustotal_api_key` (free tier:
                          4 lookups a minute, 500 a day, which the agent respects)
       MalwareBazaar      abuse.ch malware samples; needs `abusech_auth_key` (free)
  3. combines that with what the file itself shows (type, packed/encrypted content, a
     double extension like invoice.pdf.exe, Office macros, where it was saved) into a
     0-100 risk score, and reports files scoring 40 or more.

Results are cached per hash (malicious and known-good for 30 days, unknown for 1 day)
so a file is looked up once, not on every scan.
"""

import hashlib
import json
import os
import re
import time
import zipfile

from .behavior import entropy
from .detection import Finding

RISKY_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
             ".wsf", ".hta", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".dmg", ".pkg", ".app", ".command",
             ".sh", ".py", ".pl", ".elf", ".bin", ".run", ".appimage", ".deb", ".rpm", ".docm", ".xlsm", ".pptm",
             ".doc", ".xls", ".ppt", ".one", ".chm", ".scpt", ".applescript", ".zip", ".rar", ".7z"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".mp4", ".mp3"}
WEIGHTS = {
    "virustotal_malicious": 70, "virustotal_suspicious": 30, "malwarebazaar_hit": 90, "circl_known_malicious": 80,
    "clamav_hit": 90, "double_extension": 45, "executable_in_downloads": 15, "packed_or_encrypted": 20,
    "office_macro": 30, "script_dropper": 20, "disk_image_or_shortcut": 15, "unknown_everywhere": 10,
    "ml_malicious": 45,
}
TEXT = {
    "virustotal_malicious": "flagged by {n} VirusTotal engines", "virustotal_suspicious": "suspicious on VirusTotal",
    "malwarebazaar_hit": "known malware sample on MalwareBazaar ({sig})", "circl_known_malicious": "known malicious (CIRCL)",
    "clamav_hit": "ClamAV detection", "double_extension": "disguised with a double extension",
    "executable_in_downloads": "executable saved in Downloads", "packed_or_encrypted": "packed or encrypted content",
    "office_macro": "Office document with macros", "script_dropper": "script that downloads or decodes code",
    "disk_image_or_shortcut": "disk image or shortcut (common malware wrapper)",
    "unknown_everywhere": "never seen by any reputation source",
    "ml_malicious": "machine-learning model rates it {ml}% likely malicious",
}
DROPPER = re.compile(rb"(curl|wget|Invoke-WebRequest|DownloadString|FromBase64String|certutil|bitsadmin|"
                     rb"WScript\.Shell|ActiveXObject|base64\s+-d|eval\(|exec\()", re.I)
MAGIC = [(b"MZ", "pe"), (b"\x7fELF", "elf"), (b"\xcf\xfa\xed\xfe", "macho"), (b"\xca\xfe\xba\xbe", "macho"),
         (b"\xfe\xed\xfa\xcf", "macho"), (b"#!", "script"), (b"\xd0\xcf\x11\xe0", "ole"), (b"PK\x03\x04", "zip")]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def file_type(head):
    for magic, t in MAGIC:
        if head.startswith(magic):
            return t
    return None


def is_candidate(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in RISKY_EXT:
        return True
    try:
        with open(path, "rb") as f:
            return file_type(f.read(8)) in ("pe", "elf", "macho")
    except OSError:
        return False


def static_signals(path, head=None):
    """Pure-ish: signals from the file itself."""
    sig = []
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    try:
        if head is None:
            with open(path, "rb") as f:
                head = f.read(256 * 1024)
    except OSError:
        head = b""
    ftype = file_type(head)
    parts = name.split(".")
    if len(parts) >= 3 and "." + parts[-2] in DOC_EXT and (ext in RISKY_EXT or ftype in ("pe", "elf", "macho")):
        sig.append("double_extension")
    if ftype in ("pe", "elf", "macho") and os.sep + "downloads" + os.sep in path.lower():
        sig.append("executable_in_downloads")
    if ftype in ("pe", "elf", "macho") and len(head) > 4096 and entropy(head[1024:]) > 7.2:
        sig.append("packed_or_encrypted")
    if ext in (".docm", ".xlsm", ".pptm") or (ftype == "ole" and b"VBA" in head) or _zip_has_macro(path, ftype):
        sig.append("office_macro")
    if (ftype == "script" or ext in (".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".sh", ".command", ".wsf")) and DROPPER.search(head):
        sig.append("script_dropper")
    if ext in (".iso", ".img", ".vhd", ".vhdx", ".lnk", ".one", ".chm"):
        sig.append("disk_image_or_shortcut")
    return sig


def _zip_has_macro(path, ftype):
    if ftype != "zip" or os.path.splitext(path)[1].lower() not in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
        return False
    try:
        with zipfile.ZipFile(path) as z:
            return any(n.lower().endswith("vbaproject.bin") for n in z.namelist())
    except Exception:
        return False


def score(signals, vt_count=0, ml_prob=None, ml_threshold=0.5):
    total = 0
    for s in signals:
        w = WEIGHTS[s]
        if s == "virustotal_malicious":
            w = min(95, 40 + 6 * vt_count)
        elif s == "ml_malicious" and ml_prob is not None:
            span = max(1e-6, 1 - ml_threshold)
            w = 40 + int(35 * min(1.0, max(0.0, (ml_prob - ml_threshold) / span)))
        total += w
    return min(100, total)


class Reputation:
    def __init__(self, cache_path, vt_key=None, abusech_key=None, circl=True, http=None, server=None, server_token=None):
        self.cache_path = cache_path
        self.vt_key = vt_key or os.environ.get("VIRUSTOTAL_API_KEY")
        self.abusech_key = abusech_key or os.environ.get("ABUSECH_AUTH_KEY")
        self.circl = circl
        self.http = http
        # A shared reputation server (falconcore-agent reputation-server) does the lookups with its own keys
        # and caches them for every device, so the API quota is spent once per file, not once per device.
        self.server = (server or os.environ.get("FALCONCORE_REPUTATION_SERVER") or "").rstrip("/") or None
        self.server_token = server_token or os.environ.get("FALCONCORE_REPUTATION_TOKEN")
        self.server_sources = []   # what the server last said it queries
        self.cache = {}
        self.vt_calls = []   # timestamps, for the free-tier rate limit
        try:
            with open(cache_path) as f:
                self.cache = json.load(f)
        except (OSError, ValueError):
            pass

    def save(self):
        os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
        if len(self.cache) > 20000:
            for k in sorted(self.cache, key=lambda k: self.cache[k].get("at", 0))[:5000]:
                self.cache.pop(k, None)
        tmp = self.cache_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.cache, f)
        os.replace(tmp, self.cache_path)

    def _session(self):
        if self.http is None:
            import requests
            self.http = requests.Session()
            self.http.headers["User-Agent"] = "falconcore-agent"
        return self.http

    def _vt_allowed(self, now):
        self.vt_calls = [t for t in self.vt_calls if now - t < 86400]
        return len([t for t in self.vt_calls if now - t < 60]) < 4 and len(self.vt_calls) < 480

    def lookup(self, digest, now=None):
        """{"vt": {...}|None, "mb": {...}|None, "circl": {...}|None, "at": ts}; cached."""
        now = now or time.time()
        c = self.cache.get(digest)
        if c:
            ttl = 86400 if c.get("verdict") == "unknown" else 30 * 86400
            if now - c.get("at", 0) < ttl and (self.server or c.get("vt") is not None or not self.vt_key or c.get("verdict") != "unknown"):
                return c
        if self.server:
            # Lookups go only through the shared server, which holds the API keys. If it can't be reached the
            # reputation step is skipped for now (ClamAV and the ML model still decide) and nothing is cached.
            res = self._ask_server(digest, now)
            if res is None:
                return {"at": now, "vt": None, "mb": None, "circl": None, "verdict": "unknown", "skipped": True}
        else:
            vt_ok = bool(self.vt_key) and self._vt_allowed(now)
            if vt_ok:
                self.vt_calls.append(now)
            res = query_sources(self._session(), digest, now, vt_key=self.vt_key if vt_ok else None,
                                abusech_key=self.abusech_key, circl=self.circl)
        res["verdict"] = verdict(res)
        self.cache[digest] = res
        return res

    def _ask_server(self, digest, now):
        """The shared server's answer (same shape as query_sources), or None when it can't be reached."""
        key = self.server_token() if callable(self.server_token) else self.server_token
        try:
            r = self._session().post(f"{self.server}/v1/hash", json={"sha256": digest}, timeout=30,
                                     headers={"x-agent-api-key": key} if key else {})
            if r.status_code != 200:
                return None
            d = r.json()
            self.server_sources = list(d.get("sources") or [])
            return {"at": now, "vt": d.get("vt"), "mb": d.get("mb"), "circl": d.get("circl"), "via": "server"}
        except Exception:
            return None

    def has_lookups(self):
        """Whether an unknown answer means something (VirusTotal or MalwareBazaar was asked)."""
        return bool(self.vt_key or self.abusech_key or {"vt", "mb"} & set(self.server_sources))

    def assess(self, path, clamav_hit=None, now=None, ml_prob=None, ml_threshold=0.5, lookup=True):
        """Score one file. Returns (Finding or None, info dict)."""
        try:
            digest = sha256(path)
        except OSError:
            return None, None
        signals = static_signals(path)
        rep = self.lookup(digest, now) if lookup else {"verdict": "unknown"}
        if ml_prob is not None and ml_prob >= ml_threshold:
            signals.append("ml_malicious")
        vt = rep.get("vt") or {}
        if vt.get("malicious", 0) >= 3:
            signals.append("virustotal_malicious")
        elif vt.get("malicious", 0) + vt.get("suspicious", 0) >= 1:
            signals.append("virustotal_suspicious")
        if (rep.get("mb") or {}).get("hit"):
            signals.append("malwarebazaar_hit")
        if (rep.get("circl") or {}).get("malicious"):
            signals.append("circl_known_malicious")
        if clamav_hit:
            signals.append("clamav_hit")
        known_good = (rep.get("circl") or {}).get("known") and not (rep.get("circl") or {}).get("malicious")
        if known_good or (vt.get("found") and vt.get("malicious", 0) == 0 and vt.get("harmless", 0) + vt.get("undetected", 0) > 20):
            signals = [s for s in signals if s in ("virustotal_malicious", "malwarebazaar_hit", "clamav_hit")]
        elif not vt.get("found") and not (rep.get("mb") or {}).get("hit") and not (rep.get("circl") or {}).get("known") \
                and not rep.get("skipped") and self.has_lookups() and signals:
            signals.append("unknown_everywhere")
        s = score(signals, vt.get("malicious", 0), ml_prob, ml_threshold)
        info = {"sha256": digest, "score": s, "signals": signals, "reputation": rep, "ml": ml_prob}
        sev = "critical" if s >= 80 else "high" if s >= 60 else "medium" if s >= 40 else None
        if not sev:
            return None, info
        reasons = "; ".join(TEXT[x].format(n=vt.get("malicious", 0), sig=(rep.get("mb") or {}).get("signature") or "?",
                                           ml=round((ml_prob or 0) * 100)) for x in signals)
        return Finding("file", "reputation.file", sev,
                       f"Risky file (score {s}): {os.path.basename(path)}: {reasons}",
                       f"reputation.file:{digest}",
                       {"category": "reputation", "path": path, "sha256": digest, "score": s, "signals": signals,
                        "virustotal": vt or None, "malwarebazaar": rep.get("mb"), "circl": rep.get("circl"),
                        "ml_probability": None if ml_prob is None else round(ml_prob, 4)}), info


def query_sources(session, digest, now, vt_key=None, abusech_key=None, circl=True):
    """Ask CIRCL hashlookup, MalwareBazaar and VirusTotal about one SHA-256 (hash only, never the file)."""
    res = {"at": now, "vt": None, "mb": None, "circl": None}
    s = session
    if circl:
        try:
            r = s.get(f"https://hashlookup.circl.lu/lookup/sha256/{digest}", timeout=15)
            if r.status_code == 200:
                d = r.json()
                res["circl"] = {"known": True, "malicious": bool(d.get("KnownMalicious")),
                                "name": d.get("FileName"), "source": d.get("source")}
            elif r.status_code == 404:
                res["circl"] = {"known": False}
        except Exception:
            pass
    if abusech_key:
        try:
            r = s.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": digest},
                       headers={"Auth-Key": abusech_key}, timeout=20)
            d = r.json()
            if d.get("query_status") == "ok" and d.get("data"):
                e = d["data"][0]
                res["mb"] = {"hit": True, "signature": e.get("signature"), "tags": e.get("tags"),
                             "first_seen": e.get("first_seen")}
            elif d.get("query_status") in ("hash_not_found", "no_results"):
                res["mb"] = {"hit": False}
        except Exception:
            pass
    if vt_key:
        try:
            r = s.get(f"https://www.virustotal.com/api/v3/files/{digest}", headers={"x-apikey": vt_key},
                      timeout=20)
            if r.status_code == 200:
                a = r.json()["data"]["attributes"]
                st = a.get("last_analysis_stats") or {}
                res["vt"] = {"found": True, "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
                             "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0),
                             "label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                             "link": f"https://www.virustotal.com/gui/file/{digest}"}
            elif r.status_code == 404:
                res["vt"] = {"found": False}
        except Exception:
            pass
    return res


def verdict(res):
    vt, mb, circl = res.get("vt") or {}, res.get("mb") or {}, res.get("circl") or {}
    if vt.get("malicious", 0) >= 3 or mb.get("hit") or circl.get("malicious"):
        return "malicious"
    if circl.get("known") or (vt.get("found") and vt.get("malicious", 0) == 0):
        return "clean"
    return "unknown"

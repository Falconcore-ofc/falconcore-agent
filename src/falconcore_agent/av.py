"""Antivirus scanning through ClamAV (https://www.clamav.net).

The agent does not ship a scanning engine: it drives the ClamAV already on the
machine (clamdscan when the clamd daemon is running, otherwise clamscan) and turns
its detections into findings. Three kinds of scan:

  * on-write   every minute, files created, changed or moved into the watched folders
               (Downloads, Desktop, Documents by default) since the last look
  * scheduled  every hour, the same folders, as a safety net
  * full       once a week, every file under the full-scan folders (your home folder)

Signatures: when the system's ClamAV signatures are out of date (or nothing keeps
them updated, as on a fresh `apt install clamav` without root), the agent keeps its
own copy up to date with freshclam in its state folder and scans with that.

Every scan and update is recorded as a "scan run" so the dashboard can show what was
scanned, when, with which engine and signature version, and what was found.

Install ClamAV:
  macOS:   brew install clamav
  Ubuntu:  sudo apt install clamav clamav-daemon
  Fedora:  sudo dnf install clamav clamav-update clamd
  Windows: https://www.clamav.net/downloads (or use Microsoft Defender, which the
           compliance check also accepts)
The agent downloads signatures itself if no freshclam service keeps them current,
so no freshclam.conf editing is needed.
"""

import json
import os
import platform
import re
import subprocess
import tempfile
import time

from .compliance import find_clamav, clamav_status, parse_clamav_version
from .detection import Finding
from .state import SKIP_DIR_NAMES

INSTALL_HELP = __doc__[__doc__.index("Install ClamAV:"):].strip()
FOUND_RE = re.compile(r"^(.*): (.+) FOUND$")
FRESHCLAM_VERSION_RE = re.compile(r"daily\.c[lv]d (?:database is up-to-date|updated) \(version: (\d+)", re.I)
EXE = ".exe" if platform.system() == "Windows" else ""


def parse_clam_output(out):
    """Lines like '/path/to/file: Eicar-Signature FOUND' -> [(path, signature)]."""
    hits = []
    for line in out.splitlines():
        m = FOUND_RE.match(line.strip())
        if m:
            hits.append((m.group(1), m.group(2)))
    return hits


def parse_freshclam_output(out):
    """Daily signature version from freshclam output, or None."""
    m = FRESHCLAM_VERSION_RE.search(out)
    return m.group(1) if m else None


def clamd_running(clamdscan):
    try:
        p = subprocess.run([clamdscan, "--ping", "1"], capture_output=True, text=True, timeout=5,
                           stdin=subprocess.DEVNULL)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _sibling(exe, name):
    """Path of another ClamAV tool next to `exe` (clamscan -> freshclam), or on PATH."""
    if exe:
        c = os.path.join(os.path.dirname(exe), name + EXE)
        if os.path.exists(c):
            return c
    import shutil
    return shutil.which(name)


def _write_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


class SignatureManager:
    """Decides which signature database to scan with, and keeps the agent's own copy fresh.

    The system database is used while it is fresh (updated within `system_fresh_days`).
    Otherwise the agent runs freshclam into `datadir` every `interval_hours` (ClamAV asks
    clients not to check more than once an hour) and scans with --database=datadir."""

    def __init__(self, datadir, interval_hours=6, system_fresh_days=2, enabled=True):
        self.datadir = datadir
        self.interval = max(1.0, float(interval_hours)) * 3600
        self.system_fresh_days = system_fresh_days
        self.enabled = enabled
        self.state_path = os.path.join(datadir, "falconcore-signatures.json")
        self.last_attempt = 0.0
        self.last_success = 0.0
        self.version = None
        self.last_error = None
        try:
            with open(self.state_path) as f:
                d = json.load(f)
            self.last_attempt = float(d.get("last_attempt", 0))
            self.last_success = float(d.get("last_success", 0))
            self.version = d.get("version")
            self.last_error = d.get("last_error")
        except (OSError, ValueError):
            pass

    def _save(self):
        _write_json(self.state_path, {"last_attempt": self.last_attempt, "last_success": self.last_success,
                                      "version": self.version, "last_error": self.last_error})

    def own_db_ready(self):
        try:
            names = os.listdir(self.datadir)
        except OSError:
            return False
        return any(n.startswith("main.") for n in names) and any(n.startswith("daily.") for n in names)

    def use_own_db(self, system=None):
        """True when scans should use the agent's database instead of the system one."""
        if not self.enabled:
            return False
        system = system if system is not None else clamav_status(self.system_fresh_days)
        if system.get("installed") and system.get("fresh"):
            return False
        return self.own_db_ready()

    def needs_update(self, system=None, now=None):
        if not self.enabled:
            return False
        now = now or time.time()
        system = system if system is not None else clamav_status(self.system_fresh_days)
        if not system.get("installed"):
            return False
        if system.get("fresh") and not self.own_db_ready():
            return False  # the OS keeps signatures current; nothing for us to do
        # back off for an hour after a failure, otherwise update every `interval`
        wait = 3600 if self.last_error else self.interval
        return now - self.last_attempt >= wait

    def freshclam_conf(self):
        path = os.path.join(self.datadir, "freshclam.conf")
        body = (f"DatabaseDirectory {self.datadir}\n"
                "DatabaseMirror database.clamav.net\n"
                "DNSDatabaseInfo current.cvd.clamav.net\n"
                "ConnectTimeout 30\nReceiveTimeout 300\n")
        try:
            with open(path) as f:
                if f.read() == body:
                    return path
        except OSError:
            pass
        os.makedirs(self.datadir, exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
        return path

    def update(self, now=None):
        """Run freshclam into datadir. Returns a scan-run record (kind "signature_update")."""
        started = now or time.time()
        exe = _sibling(find_clamav(), "freshclam")
        rec = {"kind": "signature_update", "trigger": "scheduled", "startedAt": started, "engine": "freshclam",
               "scanned": 0, "detections": 0}
        if not exe:
            rec.update(error="freshclam not found", finishedAt=time.time())
            return rec
        self.last_attempt = started
        try:
            conf = self.freshclam_conf()
            p = subprocess.run([exe, f"--config-file={conf}", f"--datadir={self.datadir}", "--stdout"],
                               capture_output=True, text=True, timeout=1800, errors="replace",
                               stdin=subprocess.DEVNULL)
            out, code = p.stdout + p.stderr, p.returncode
        except (OSError, subprocess.SubprocessError) as e:
            out, code = str(e), -1
        version = parse_freshclam_output(out)
        if code == 0 or (version and self.own_db_ready()):
            self.last_success = time.time()
            self.version = version or self.version
            self.last_error = None
        else:
            err = next((l for l in out.splitlines() if "ERROR" in l or "WARNING" in l), out.strip()[-200:])
            self.last_error = (err or f"freshclam exited with {code}")[:300]
        self._save()
        rec.update(finishedAt=time.time(), signatureVersion=self.version, error=self.last_error,
                   details={"datadir": self.datadir, "exitCode": code})
        return rec


class AVScanner:
    def __init__(self, state_path, roots, max_files=5000, max_file_mb=100, timeout=1800,
                 full_roots=None, signatures=None):
        self.state_path = state_path
        self.roots = [os.path.expanduser(r) for r in roots]
        self.full_roots = [os.path.expanduser(r) for r in (full_roots or ["~"])]
        self.max_files = max_files
        self.max_bytes = max_file_mb * 1024 * 1024
        self.timeout = timeout
        self.signatures = signatures
        self.last_scan = 0.0        # scheduled / on-write watermark: files changed after this are new
        self.last_full_scan = 0.0
        self.last_result = None
        self._load()

    # ------------------------------------------------------------------ state
    def _load(self):
        try:
            with open(self.state_path) as f:
                d = json.load(f)
            self.last_scan = float(d.get("last_scan", 0))
            self.last_full_scan = float(d.get("last_full_scan", 0))
            self.last_result = d.get("last_result")
        except (OSError, ValueError):
            pass

    def _save(self):
        _write_json(self.state_path, {"last_scan": self.last_scan, "last_full_scan": self.last_full_scan,
                                      "last_result": self.last_result})

    # ------------------------------------------------------------------ file selection
    def changed_files(self, since, roots=None, max_files=None):
        """Files under the roots created, modified or moved in after `since` (mtime or ctime,
        so unzipped files that keep an old mtime still count), newest first, capped."""
        out = []
        cap = max_files or self.max_files
        for root in (roots or self.roots):
            if os.path.isfile(root):
                out.append((time.time(), root))
                continue
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES and not d.startswith(".")]
                for name in filenames:
                    p = os.path.join(dirpath, name)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    changed = max(st.st_mtime, st.st_ctime)
                    if changed > since and 0 < st.st_size <= self.max_bytes:
                        out.append((changed, p))
        out.sort(reverse=True)
        return [p for _, p in out[:cap]]

    # ------------------------------------------------------------------ engine
    def engine(self):
        """(exe, engine name, database dir or None, signature version or None, error or None)."""
        exe = find_clamav()
        if not exe:
            return None, None, None, None, "ClamAV is not installed"
        system = clamav_status(self.signatures.system_fresh_days if self.signatures else 7)
        own = self.signatures.use_own_db(system) if self.signatures else False
        if own or os.path.basename(exe).startswith("clamdscan") and not clamd_running(exe):
            # clamd uses its own database and can't be pointed at ours
            plain = _sibling(exe, "clamscan")
            exe = plain or exe
        database = self.signatures.datadir if own else None
        version = self.signatures.version if own else system.get("dbVersion")
        return exe, os.path.basename(exe).replace(".exe", ""), database, version, None

    def clamd_available(self):
        exe = find_clamav()
        return bool(exe and os.path.basename(exe).startswith("clamdscan") and clamd_running(exe)
                    and not (self.signatures and self.signatures.use_own_db()))

    def scan(self, paths=None, full=False, trigger=None):
        """Scan `paths` (files or folders), every file under the full-scan folders (`full`),
        or the files changed since the last scan. Returns a scan-run record:
        {kind, trigger, startedAt, finishedAt, engine, signatureVersion, scanned,
         detections: [(path, sig)], error}."""
        started = time.time()
        kind = "custom" if paths else "full" if full else "incremental"
        rec = {"kind": kind, "trigger": trigger or ("manual" if paths else "scheduled"), "startedAt": started,
               "engine": None, "signatureVersion": None, "scanned": 0, "detections": [], "error": None}
        exe, engine, database, sigver, err = self.engine()
        rec.update(engine=engine, signatureVersion=sigver)
        if err:
            rec.update(error=err, finishedAt=time.time())
            return rec
        if paths:
            targets = [os.path.expanduser(p) for p in paths]
        elif full:
            targets = self.changed_files(0, roots=self.full_roots, max_files=max(self.max_files, 200000))
        else:
            targets = self.changed_files(self.last_scan)
        if targets:
            hits, error = self._run(exe, engine, database, targets)
            rec.update(scanned=len(targets), detections=hits, error=error)
        if full:
            self.last_full_scan = started
        elif not paths:
            self.last_scan = started
        rec["finishedAt"] = time.time()
        if not paths:
            self.last_result = {"at": started, "kind": kind, "scanned": rec["scanned"],
                                "detections": len(rec["detections"]), "engine": engine,
                                "signatureVersion": sigver, "error": rec["error"]}
        self._save()
        return rec

    def _run(self, exe, engine, database, targets):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as lst:
            lst.write("\n".join(targets))
            list_path = lst.name
        cmd = [exe, "--no-summary", "--infected", f"--file-list={list_path}"]
        if engine.startswith("clamdscan"):
            cmd.insert(1, "--fdpass")
        else:
            cmd.insert(1, "--recursive")
            if database:
                cmd.insert(1, f"--database={database}")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, errors="replace",
                               stdin=subprocess.DEVNULL)
            out, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            return [], f"scan timed out after {self.timeout}s"
        except OSError as e:
            return [], str(e)
        finally:
            try:
                os.unlink(list_path)
            except OSError:
                pass
        hits = parse_clam_output(out)
        # exit codes: 0 clean, 1 virus found, 2 error (2 can also mean some files were unreadable)
        error = None
        if code == 2 and not hits:
            error = next((l for l in out.splitlines() if "ERROR" in l), "ClamAV reported an error")[:200]
        return hits, error


def detection_findings(hits, engine, trigger=None):
    out = []
    for path, sig in hits:
        out.append(Finding(
            kind="file", rule="av.malware", severity="critical",
            title=f"Malware detected by ClamAV: {sig} in {os.path.basename(path)}",
            key=f"av.malware:{path}:{sig}",
            details={"path": path, "signature": sig, "engine": engine, "category": "antivirus",
                     **({"trigger": trigger} if trigger else {})},
        ))
    return out


def run_record(rec):
    """A scan-run record ready to send: detections as a count plus up to 50 samples."""
    out = {k: v for k, v in rec.items() if k != "detections"}
    hits = rec.get("detections") or []
    if isinstance(hits, list):
        out["detections"] = len(hits)
        if hits:
            out.setdefault("details", {})["samples"] = [{"path": p, "signature": s} for p, s in hits[:50]]
    for k in ("startedAt", "finishedAt"):
        if isinstance(out.get(k), (int, float)):
            out[k] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(out[k]))
    return out


__all__ = ["AVScanner", "SignatureManager", "detection_findings", "run_record", "parse_clam_output",
           "parse_freshclam_output", "parse_clamav_version", "INSTALL_HELP"]

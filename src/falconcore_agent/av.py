"""Antivirus scanning through ClamAV (https://www.clamav.net).

The agent does not ship a scanning engine: it drives the ClamAV already on the
machine (clamdscan when the clamd daemon is running, otherwise clamscan) and turns
its detections into findings. Scans are incremental: only files created or changed
since the last scan are sent to ClamAV, so the hourly scan stays cheap.

Install ClamAV:
  macOS:   brew install clamav && cp "$(brew --prefix)/etc/clamav/freshclam.conf.sample" \\
           "$(brew --prefix)/etc/clamav/freshclam.conf" && sed -i '' 's/^Example/#Example/' \\
           "$(brew --prefix)/etc/clamav/freshclam.conf" && freshclam
  Ubuntu:  sudo apt install clamav clamav-daemon
  Windows: https://www.clamav.net/downloads (or use Microsoft Defender, which the
           compliance check also accepts)
"""

import json
import os
import re
import subprocess
import tempfile
import time

from .compliance import find_clamav
from .detection import Finding
from .state import SKIP_DIR_NAMES

INSTALL_HELP = __doc__[__doc__.index("Install ClamAV:"):].strip()
FOUND_RE = re.compile(r"^(.*): (.+) FOUND$")


def parse_clam_output(out):
    """Lines like '/path/to/file: Eicar-Signature FOUND' -> [(path, signature)]."""
    hits = []
    for line in out.splitlines():
        m = FOUND_RE.match(line.strip())
        if m:
            hits.append((m.group(1), m.group(2)))
    return hits


def clamd_running(clamdscan):
    try:
        p = subprocess.run([clamdscan, "--ping", "1"], capture_output=True, text=True, timeout=5)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class AVScanner:
    def __init__(self, state_path, roots, max_files=5000, max_file_mb=100, timeout=1800):
        self.state_path = state_path
        self.roots = [os.path.expanduser(r) for r in roots]
        self.max_files = max_files
        self.max_bytes = max_file_mb * 1024 * 1024
        self.timeout = timeout
        self.last_scan = 0.0
        self.last_result = None
        self._load()

    # ------------------------------------------------------------------ state
    def _load(self):
        try:
            with open(self.state_path) as f:
                d = json.load(f)
            self.last_scan = float(d.get("last_scan", 0))
            self.last_result = d.get("last_result")
        except (OSError, ValueError):
            pass

    def _save(self):
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"last_scan": self.last_scan, "last_result": self.last_result}, f)
        os.replace(tmp, self.state_path)

    # ------------------------------------------------------------------ scanning
    def changed_files(self, since):
        """Files under the roots modified after `since`, newest first, capped at max_files."""
        out = []
        for root in self.roots:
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
                    if st.st_mtime > since and 0 < st.st_size <= self.max_bytes:
                        out.append((st.st_mtime, p))
        out.sort(reverse=True)
        return [p for _, p in out[: self.max_files]]

    def scan(self, paths=None, full=False):
        """Scan `paths` (files or folders), or the files changed since the last scan.
        Returns {"engine", "scanned", "detections": [(path, sig)], "error"}."""
        exe = find_clamav()
        if not exe:
            return {"engine": None, "scanned": 0, "detections": [], "error": "ClamAV is not installed"}
        engine = os.path.basename(exe)
        if engine.startswith("clamdscan") and not clamd_running(exe):
            plain = exe.replace("clamdscan", "clamscan")
            exe = plain if os.path.exists(plain) else exe
            engine = os.path.basename(exe)
        started = time.time()
        if paths:
            targets = [os.path.expanduser(p) for p in paths]
        else:
            targets = self.changed_files(0 if full else self.last_scan)
        if not targets:
            self.last_scan = started
            self.last_result = {"at": started, "scanned": 0, "detections": 0, "engine": engine}
            self._save()
            return {"engine": engine, "scanned": 0, "detections": [], "error": None}
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as lst:
            lst.write("\n".join(targets))
            list_path = lst.name
        cmd = [exe, "--no-summary", "--infected", f"--file-list={list_path}"]
        if engine.startswith("clamdscan"):
            cmd.insert(1, "--fdpass")
        else:
            cmd.insert(1, "--recursive")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, errors="replace")
            out, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            return {"engine": engine, "scanned": len(targets), "detections": [], "error": f"scan timed out after {self.timeout}s"}
        except OSError as e:
            return {"engine": engine, "scanned": len(targets), "detections": [], "error": str(e)}
        finally:
            try:
                os.unlink(list_path)
            except OSError:
                pass
        hits = parse_clam_output(out)
        # clamscan exit codes: 0 clean, 1 virus found, 2 error (2 can also mean some files were unreadable)
        error = None
        if code == 2 and not hits:
            error = next((l for l in out.splitlines() if "ERROR" in l), "ClamAV reported an error")[:200]
        if not paths:
            self.last_scan = started
        self.last_result = {"at": started, "scanned": len(targets), "detections": len(hits), "engine": engine, "error": error}
        self._save()
        return {"engine": engine, "scanned": len(targets), "detections": hits, "error": error}


def detection_findings(hits, engine):
    out = []
    for path, sig in hits:
        out.append(Finding(
            kind="file", rule="av.malware", severity="critical",
            title=f"Malware detected by ClamAV: {sig} in {os.path.basename(path)}",
            key=f"av.malware:{path}:{sig}",
            details={"path": path, "signature": sig, "engine": engine},
        ))
    return out

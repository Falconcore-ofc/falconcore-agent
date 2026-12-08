"""Persistent agent state: finding de-duplication and a file-hash cache.

Stored next to the agent config (agent-state.json) so restarts don't re-report
everything or re-hash unchanged files.
"""

import hashlib
import json
import os
import time

DEFAULT_REALERT_SECONDS = 24 * 3600
SKIP_DIR_NAMES = {".git", "node_modules", ".venv", "venv", "__pycache__", ".Trash", "Library",
                  ".cache", "AppData", "$RECYCLE.BIN", ".npm", ".cargo", ".rustup"}


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


class AgentState:
    def __init__(self, path, realert_seconds=DEFAULT_REALERT_SECONDS, max_hash_entries=50000):
        self.path = path
        self.realert_seconds = realert_seconds
        self.max_hash_entries = max_hash_entries
        self.seen = {}       # finding key -> {"first": ts, "last_reported": ts, "last_seen": ts}
        self.hashes = {}     # path -> [size, mtime_ns, sha256]
        self.restored = {}   # path -> sha256 the user restored from quarantine (don't re-quarantine)
        self._dirty = False
        self.load()

    # ------------------------------------------------------------------ persistence
    def load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            self.seen = data.get("seen", {}) or {}
            self.hashes = data.get("hashes", {}) or {}
            self.restored = data.get("restored", {}) or {}
        except (OSError, ValueError):
            self.seen, self.hashes, self.restored = {}, {}, {}

    def save(self):
        if not self._dirty:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"version": 1, "seen": self.seen, "hashes": self.hashes, "restored": self.restored}, f)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        self._dirty = False

    # ------------------------------------------------------------------ findings
    def filter_new(self, findings, now=None):
        """Return only findings that are new, or have not been reported for realert_seconds."""
        now = now or time.time()
        out = []
        for f in findings:
            entry = self.seen.get(f.key)
            if entry is None:
                self.seen[f.key] = {"first": now, "last_reported": now, "last_seen": now}
                out.append(f)
            else:
                entry["last_seen"] = now
                if now - entry.get("last_reported", 0) >= self.realert_seconds:
                    entry["last_reported"] = now
                    out.append(f)
            self._dirty = True
        # forget findings not observed for a week so the file doesn't grow forever
        cutoff = now - 7 * 24 * 3600
        for k in [k for k, v in self.seen.items() if v.get("last_seen", 0) < cutoff]:
            del self.seen[k]
        return out

    def recently_reported(self, key, now=None):
        """True if this finding key was reported less than realert_seconds ago."""
        entry = self.seen.get(key)
        return bool(entry) and (now or time.time()) - entry.get("last_reported", 0) < self.realert_seconds

    def mark_restored(self, path, sha256):
        self.restored[path] = sha256
        self._dirty = True

    def is_restored(self, path, sha256):
        return bool(sha256) and self.restored.get(path) == sha256

    # ------------------------------------------------------------------ hashing
    def hash_for(self, path, st=None):
        """SHA-256 of path, cached by (size, mtime_ns). Returns None if unreadable."""
        try:
            st = st or os.stat(path)
        except OSError:
            return None
        cached = self.hashes.get(path)
        if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
            return cached[2]
        try:
            digest = sha256_file(path)
        except OSError:
            return None
        self.hashes[path] = [st.st_size, st.st_mtime_ns, digest]
        self._dirty = True
        if len(self.hashes) > self.max_hash_entries:
            for p in list(self.hashes)[: len(self.hashes) - self.max_hash_entries]:
                del self.hashes[p]
        return digest

    def prune_missing(self, keep_paths):
        gone = [p for p in self.hashes if p not in keep_paths]
        for p in gone:
            del self.hashes[p]
        if gone:
            self._dirty = True


def walk_files(roots, max_size_bytes=200 * 1024 * 1024, max_files=20000):
    """Yield (path, stat) for regular files under roots, skipping junk dirs, hidden dirs,
    symlinks and very large files. Stops after max_files."""
    count = 0
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES and not d.startswith(".")]
            for name in filenames:
                if name.startswith("."):
                    continue
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not os.path.isfile(p) or os.path.islink(p) or st.st_size > max_size_bytes:
                    continue
                yield p, st
                count += 1
                if count >= max_files:
                    return

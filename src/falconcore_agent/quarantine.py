"""Quarantine store helpers used by the CLI (`falconcore-agent quarantine ...`)."""

import json
import os
import shutil

from .state import sha256_file

QUARANTINE_DIR = os.path.expanduser("~/FalconCore/Quarantine")
METADATA_FILE = os.path.expanduser("~/FalconCore/quarantine_metadata.json")


def load(metadata_file=METADATA_FILE):
    try:
        with open(metadata_file) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save(entries, metadata_file=METADATA_FILE):
    os.makedirs(os.path.dirname(metadata_file), exist_ok=True)
    tmp = metadata_file + ".tmp"
    with open(tmp, "w") as f:
        json.dump(entries, f, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, metadata_file)


def find(entries, ident):
    """Match a full id or a unique prefix of at least 4 characters."""
    if ident in entries:
        return ident
    matches = [k for k in entries if len(ident) >= 4 and k.startswith(ident)]
    return matches[0] if len(matches) == 1 else None


def restore(ident, metadata_file=METADATA_FILE, state=None, dest=None):
    """Move a quarantined file back. Returns (ok, message, restored_path)."""
    entries = load(metadata_file)
    key = find(entries, ident)
    if not key:
        return False, f"No quarantined file matches '{ident}' (run: falconcore-agent quarantine list)", None
    meta = entries[key]
    src = meta.get("quarantine_path")
    if not src or not os.path.exists(src):
        return False, f"Quarantined copy is missing: {src}", None

    expected = (meta.get("file_hash") or "").lower()
    actual = sha256_file(src)
    if expected and expected != "unknown" and actual != expected:
        return False, "Quarantined file changed since it was quarantined (hash mismatch); not restoring", None

    target = dest or meta.get("original_path")
    if not target:
        return False, "Original path unknown; pass --to <path>", None
    if os.path.exists(target):
        root, ext = os.path.splitext(target)
        n = 1
        while os.path.exists(f"{root}.restored{'' if n == 1 else n}{ext}"):
            n += 1
        target = f"{root}.restored{'' if n == 1 else n}{ext}"
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    shutil.move(src, target)

    mode = (meta.get("original_metadata") or {}).get("mode")
    if mode:
        try:
            os.chmod(target, int(mode, 8) & 0o777)
        except (OSError, ValueError):
            pass

    del entries[key]
    save(entries, metadata_file)
    if state is not None:
        state.mark_restored(target, actual)
        state.save()
    return True, f"Restored to {target}", target

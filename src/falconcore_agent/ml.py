"""Pre-execution machine-learning scoring of files (static features, no execution).

A clean-room implementation of the published approach (Saxe & Berlin 2015; the EMBER and
EMBER2024 benchmarks): a gradient-boosted tree model reads features of a file's bytes and
outputs the probability that it is malicious, before the file ever runs.

Features (696 values, format-independent, so one model covers Windows PE, .NET, Linux
ELF and PDF files): general info (size, entropy, first bytes), the byte histogram, the
byte/entropy histogram, and printable-string statistics with counts of indicator
patterns (URLs, IPs, registry keys, PowerShell, crypto, ...). They are computed exactly
as EMBER2024's feature version 3 defines them (Apache-2.0, FutureComputing4AI/EMBER2024),
reimplemented here in pure Python so the agent needs no numpy or LightGBM.

The model is trained on EMBER2024's labelled features (see tools/train_model.py) and
shipped as model/file_model.json.gz; the agent evaluates its trees directly.
"""

import gzip
import json
import math
import os
import re
from array import array

MAX_BYTES = 16 * 1024 * 1024
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model", "file_model.json.gz")

STRING_PATTERNS = {
    "url": "\\b(?:http|https|ftp):\\/\\/[a-zA-Z0-9-._~:?#[\\]@!$&'()*+,;=]+",
    "ipv4_addr": "\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b",
    "ipv6_addr": "\\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\\b|\\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\\b|\\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\\b",
    "mac_addr": "\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b",
    # EMBER2024 v3 uses the MAC pattern for email too; kept identical so features match the training data
    "email_addr": "\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b",
    "btc_wallet": "[13][a-km-zA-HJ-NP-Z1-9]{25,34}",
    "file_path": "\\bC:/", "dos_msg": "!This program ", "registry_key": "\\b(?:KHEY_|KHLM|HKCU)",
    "/dev/": "/dev/", "/proc/": "/proc/", "/bin/": "/bin/", "/usr/": "/usr/", "/tmp/": "/tmp/",
    "/URI": "/URI", "/FlateDecode": "/FlateDecode", "/EmbeddedFile": "/EmbeddedFile",
    "html": "(?i)html", "javascript": "(?i)javascript", "<script": "(?i)<script", ".click(": "(?i).click",
    "onlick": "(?i)onclick", "powershell": "(?i)powershell", "Invoke-Expression": "Invoke-Expression",
    "Invoke-Command": "Invoke-Command", "Start-process": "Start-process", "get": "(?i)GET /", "post": "(?i)POST /",
    "http": "(?i)HTTP/", "http://": "(?i)http://", "https://": "(?i)https://", "ftp": "(?i)ftp:",
    "useragent": "(?i)User-Agent", "cookie": "(?i)cookie", "internet": "(?i)internet", "download": "(?i)download",
    "connect": "(?i)connect", "base64": "(?i)base64",
    "base64string": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "crypt": "crypt",
    "encode": "(?i)encode", "decode": "(?i)decode",
}
for _w in ("cache certificate clipboard command create debug delete desktop directory disk environment enum exit "
           "file hostname install hidden keyboard memory module mutex password privilege process remote resource "
           "security service shell snapshot system thread token wallet window").split():
    STRING_PATTERNS[_w] = "(?i)" + _w
_REGEX = {k: re.compile(v) for k, v in STRING_PATTERNS.items()}
REGEX_ORDER = sorted(STRING_PATTERNS)
ALLSTRINGS = re.compile(b"[\x20-\x7f]{5,}")
DIM = 7 + 256 + 256 + 177


# --------------------------------------------------------------------------- raw features (pure Python)

def _entropy(counts, total):
    h = 0.0
    for c in counts:
        if c:
            p = c / total
            h -= p * math.log2(p)
    return h


def raw_features(data, is_pe=False):
    """The four EMBER2024 feature groups as raw objects (same shapes as the dataset's JSON)."""
    size = len(data)
    hist = [data.count(bytes((i,))) for i in range(256)]
    general = {"size": size, "entropy": _entropy(hist, size) if size else 0.0, "is_pe": 1 if is_pe else 0,
               "start_bytes": [data[i] if size > i else 0 for i in range(4)]}
    # byte/entropy histogram: 2048-byte windows every 1024 bytes, 16 coarse bins (high nibble)
    nib = data.translate(bytes(b >> 4 for b in range(256)))
    out = [0] * 256

    def add(counts, window):
        h = 0.0
        for c in counts:
            if c:
                p = c / window
                h -= p * math.log2(p)
        hbin = min(15, int(h * 2 * 2))
        base = hbin * 16
        for i, c in enumerate(counts):
            out[base + i] += c

    if size < 2048:
        if size:
            add([nib.count(bytes((i,))) for i in range(16)], 2048)
    else:
        chunks = [[nib.count(bytes((i,)), k, k + 1024) for i in range(16)] for k in range(0, size - 1023, 1024)]
        for k in range(0, (size - 2048) // 1024 + 1):
            a, b = chunks[k], chunks[k + 1]
            add([a[i] + b[i] for i in range(16)], 2048)
    strings = ALLSTRINGS.findall(data)
    if strings:
        joined = b"".join(strings)
        dist = [joined.count(bytes((i + 0x20,))) for i in range(96)]
        printables = len(joined)
        avlength = printables / len(strings)
        sent = _entropy(dist, printables)
    else:
        dist, printables, avlength, sent = [0] * 96, 0, 0, 0.0
    counts = {}
    for s in strings:
        t = s.decode("ascii", "replace")
        for k, r in _REGEX.items():
            if r.search(t):
                counts[k] = counts.get(k, 0) + 1
    return {"general": general, "histogram": hist, "byteentropy": out,
            "strings": {"numstrings": len(strings), "avlength": avlength, "printabledist": dist,
                        "printables": printables, "entropy": sent, "string_counts": counts}}


def vector(raw):
    """696 floats from raw objects (works for the agent's raw_features and EMBER2024 JSON lines)."""
    g = raw["general"]
    v = [float(g["size"]), float(g["entropy"]), float(g["is_pe"])] + [float(x) for x in g["start_bytes"]]
    for key in ("histogram", "byteentropy"):
        h = raw[key]
        s = float(sum(h)) or 1.0
        v += [x / s for x in h]
    st = raw["strings"]
    div = float(st["printables"]) if st["printables"] > 0 else 1.0
    v += [float(st["numstrings"]), float(st["avlength"]), float(st["printables"])]
    v += [x / div for x in st["printabledist"]]
    v.append(float(st["entropy"]))
    sc = st.get("string_counts") or {}
    v += [float(sc.get(k, 0)) for k in REGEX_ORDER]
    return v


# --------------------------------------------------------------------------- model

class TreeModel:
    """Evaluates a LightGBM binary model exported by tools/train_model.py:
    {"trees": [[feature, threshold, left, right, value], ...] per tree (node arrays), "threshold": t}
    A node with feature -1 is a leaf holding `value`; children are node indexes."""

    def __init__(self, data):
        self.trees = data["trees"]
        self.threshold = float(data.get("threshold", 0.5))
        self.dim = int(data.get("dim") or DIM)
        self.meta = data.get("meta", {})

    @classmethod
    def load(cls, path=MODEL_PATH):
        try:
            with gzip.open(path, "rt") as f:
                return cls(json.load(f))
        except (OSError, ValueError, KeyError):
            return None

    def margin(self, x):
        total = 0.0
        for nodes in self.trees:
            i = 0
            while True:
                f, thr, left, right, val = nodes[i]
                if f < 0:
                    total += val
                    break
                xv = x[f]
                i = left if (xv <= thr or xv != xv) else right
        return total

    def predict(self, x):
        m = self.margin(x)
        return 1.0 / (1.0 + math.exp(-m)) if m > -700 else 0.0


_MODEL = None
MODEL_V2_PATH = os.path.join(os.path.dirname(MODEL_PATH), "file_model_v2.json.gz")


def _pefile_available():
    try:
        import pefile  # noqa: F401
        return True
    except ImportError:
        return False


def model():
    """The best bundled model this install can feed: v2 (2560 features, needs pefile), else v1 (696)."""
    global _MODEL
    if _MODEL is None:
        m = TreeModel.load(MODEL_V2_PATH) if _pefile_available() and os.path.exists(MODEL_V2_PATH) else None
        _MODEL = m or TreeModel.load() or False
    return _MODEL or None


# File formats in the EMBER2024 training data: Windows PE (Win32, Win64, .NET), ELF and PDF.
TRAINED_MAGIC = (b"MZ", b"\x7fELF", b"%PDF")


def score_file(path, mdl=None):
    """Probability (0-1) that the file is malicious, or None when there is no model, the
    file can't be read or it isn't a PE, ELF or PDF file (the formats the model was trained on). Files over 16 MB are scored on their first 16 MB."""
    mdl = mdl or model()
    if not mdl:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES)
    except OSError:
        return None
    if not data or not data.startswith(TRAINED_MAGIC):
        return None  # Mach-O, scripts, Office files, ... are outside EMBER2024, so a score would mean little
    if mdl.dim > DIM:   # v2: the full EMBER2024 feature set, PE structure included
        from . import ml_pe
        return mdl.predict(ml_pe.file_vector(data))
    return mdl.predict(array("f", vector(raw_features(data, is_pe=data[:2] == b"MZ"))).tolist())

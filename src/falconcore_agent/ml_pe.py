"""PE-specific features for the v2 file model, in pure Python.

A re-implementation of the EMBER2024 (thrember, Apache-2.0) vectorization of the header, section,
imports, exports, data-directory, Rich-header and pefile-warning feature groups, so the agent turns
the same raw feature objects into the same numbers as the dataset the model was trained on.
Authenticode features are left out (they need a full PKCS#7 parser); signing status reaches the
agent through its own code-signature checks instead.

scikit-learn's FeatureHasher is reproduced with a pure-Python MurmurHash3 (x86, 32-bit, seed 0).
tools/train_model.py checks this module against scikit-learn on real dataset rows before training.
See NOTICE.
"""

import math
import os
from array import array

from . import ml as base

# ---------------------------------------------------------------------------- feature hashing

def murmurhash3_32(data, seed=0):
    """MurmurHash3 x86_32 of bytes, as a signed int32 (sklearn.utils.murmurhash3_32, positive=False)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    n = len(data)
    nblocks = n // 4
    for i in range(nblocks):
        k = int.from_bytes(data[4 * i:4 * i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[4 * nblocks:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def hash_features(items, n, alternate_sign=True):
    """sklearn FeatureHasher(n, input_type="pair" or "string").transform([items]) as a list.
    items: iterable of str (value 1) or (str, number) pairs."""
    out = [0.0] * n
    for it in items:
        if isinstance(it, tuple):
            name, value = it
        else:
            name, value = it, 1
        h = murmurhash3_32(str(name).encode("utf-8"))
        idx = abs(h) % n
        if alternate_sign and h < 0:
            value = -value
        out[idx] += value
    return out


# ---------------------------------------------------------------------------- groups

MACHINE_TYPES = ["UNKNOWN", "I386", "R3000", "R4000", "R10000", "WCEMIPSV2", "ALPHA", "SH3", "SH3DSP", "SH3E", "SH4",
                 "SH5", "ARM", "THUMB", "ARMNT", "AM33", "POWERPC", "POWERPCFP", "IA64", "MIPS16", "ALPHA64", "AXP64",
                 "MIPSFPU", "MIPSFPU16", "TRICORE", "CEF", "EBC", "RISCV32", "RISCV64", "RISCV128", "LOONGARCH32",
                 "LOONGARCH64", "AMD64", "M32R", "ARM64", "CEE"]
MACHINE_IDX = {"IMAGE_FILE_MACHINE_" + m: i for i, m in enumerate(MACHINE_TYPES)}
SUBSYSTEMS = ["UNKNOWN", "NATIVE", "WINDOWS_GUI", "WINDOWS_CUI", "OS2_CUI", "POSIX_CUI", "NATIVE_WINDOWS",
              "WINDOWS_CE_GUI", "EFI_APPLICATION", "EFI_BOOT_SERVICE_DRIVER", "EFI_RUNTIME_DRIVER", "EFI_ROM", "XBOX",
              "WINDOWS_BOOT_APPLICATION"]
SUBSYSTEM_IDX = {"IMAGE_SUBSYSTEM_" + s: i for i, s in enumerate(SUBSYSTEMS)}
IMAGE_CHARS = ["RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED", "AGGRESIVE_WS_TRIM",
               "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO", "32BIT_MACHINE", "DEBUG_STRIPPED",
               "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM", "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI"]
DLL_CHARS = ["HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION", "NO_SEH", "NO_BIND",
             "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE"]
DOS_MEMBERS = ["e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp", "e_csum",
               "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew"]
OPTIONAL = ["major_image_version", "minor_image_version", "major_linker_version", "minor_linker_version",
            "major_operating_system_version", "minor_operating_system_version", "major_subsystem_version",
            "minor_subsystem_version", "sizeof_code", "sizeof_headers", "sizeof_image", "sizeof_initialized_data",
            "sizeof_uninitialized_data", "sizeof_stack_reserve", "sizeof_stack_commit", "sizeof_heap_reserve",
            "sizeof_heap_commit", "address_of_entrypoint", "base_of_code", "image_base", "section_alignment",
            "checksum", "number_of_rvas_and_sizes"]
DATA_DIRS = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR",
             "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED"]

_WARNINGS_PATH = os.path.join(os.path.dirname(__file__), "model", "pefile_warnings.txt")
with open(_WARNINGS_PATH) as _f:
    WARNING_IDS = {line.strip(): i for i, line in enumerate(_f) if line.strip()}

DIMS = {"header": 74, "section": 224, "imports": 1282, "exports": 129, "datadirectories": 34, "richheader": 33,
        "pefilewarnings": 88}
GROUPS = list(DIMS)
DIM = base.DIM + sum(DIMS.values())   # 696 + 1864 = 2560


def header(r):
    if not r:
        return [0.0] * 74
    coff, opt, dos = r["coff"], r["optional"], r["dos"]
    v = [coff["timestamp"], coff["number_of_sections"], coff["number_of_symbols"], coff["sizeof_optional_header"],
         coff["pointer_to_symbol_table"], MACHINE_IDX.get(coff["machine"], 0), SUBSYSTEM_IDX.get(opt["subsystem"], 0)]
    v += [opt[k] for k in OPTIONAL]
    v += [1.0 if c in coff["characteristics"] else 0.0 for c in IMAGE_CHARS]
    v += [1.0 if c in opt["dll_characteristics"] else 0.0 for c in DLL_CHARS]
    v += [dos[m] for m in DOS_MEMBERS]
    return v


def section(r):
    if not r:
        return [0.0] * 224
    secs, ov = r["sections"], r["overlay"]
    ent = [s["entropy"] for s in secs] + [ov["entropy"], 0]
    sr = [s["size_ratio"] for s in secs] + [ov["size_ratio"], 0]
    vr = [s["vsize_ratio"] for s in secs] + [0]
    v = [len(secs), sum(1 for s in secs if s["size"] == 0), sum(1 for s in secs if s["name"] == ""),
         sum(1 for s in secs if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]),
         sum(1 for s in secs if "MEM_WRITE" in s["props"]), max(ent), min(ent), max(sr), min(sr), max(vr), min(vr)]
    v += hash_features([(s["name"], s["size"]) for s in secs], 50)
    v += hash_features([(s["name"], s["vsize"]) for s in secs], 50)
    v += hash_features([(s["name"], s["entropy"]) for s in secs], 50)
    v += hash_features([f"{s['name']}:{p}" for s in secs for p in s["props"]], 50)
    v += hash_features([r["entry"]], 10)
    v += [ov["size"], ov["size_ratio"], ov["entropy"]]
    return v


def imports(r):
    if not r:
        return [0.0] * 1282
    libs = list(set(l.lower() for l in r))
    funcs = [lib.lower() + ":" + e for lib, el in r.items() for e in el]
    return [len(funcs), len(libs)] + hash_features(libs, 256, False) + hash_features(funcs, 1024, False)


def exports(r):
    if not r:
        return [0.0] * 129
    return [128.0] + hash_features(r, 128)   # upstream stores len() of the hashed vector, always 128


def datadirectories(r):
    if not r:
        return [0.0] * 34
    v = [0.0] * 34
    for d in r[1:len(r) - 1]:
        i = DATA_DIRS.index(d["name"])
        v[2 * i], v[2 * i + 1] = d["size"], d["virtual_address"]
    v[-2], v[-1] = r[0]["has_relocs"], r[0]["has_dynamic_relocs"]
    return v


def richheader(r):
    if not r:
        return [0.0] * 33
    pairs = [(str(r[i]), r[i + 1]) for i in range(0, len(r) - 1, 2)]
    return [int(len(r) / 2)] + hash_features(pairs, 32)


def pefilewarnings(r):
    if not r:
        return [0.0] * 88
    v = [0.0] * 88
    for w in r:
        i = WARNING_IDS.get(w)
        if i is not None:
            v[i] = 1.0
    v[87] = len(r)
    return v


FUNCS = {"header": header, "section": section, "imports": imports, "exports": exports,
         "datadirectories": datadirectories, "richheader": richheader, "pefilewarnings": pefilewarnings}


def vector(raw):
    """2560 floats: the 696 format-independent features, then the PE groups (zeros for non-PE files)."""
    v = base.vector(raw)
    for g in GROUPS:
        part = FUNCS[g](raw.get(g))
        assert len(part) == DIMS[g], (g, len(part))
        v += [float(x) for x in part]
    return v


# ----------------------------------------------------------------------------- raw PE features from a file
# A port of thrember's raw_features (EMBER2024, Apache-2.0) for the groups above, using pefile (MIT). It
# produces the same JSON shapes as the dataset, so `vector` turns a file on disk into the vector the model
# was trained on. pefile is optional: without it, PE files are scored by the 696-feature model.

_WARN_SUFFIXES = [w[3:] for w in WARNING_IDS if w.startswith("...")]
_WARN_PREFIXES = [w[:-3] for w in WARNING_IDS if not w.startswith("...")]


def _entropy_bytes(b):
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _dec(b, limit=None):
    s = b.decode(errors="ignore") if isinstance(b, (bytes, bytearray)) else str(b)
    return s[:limit] if limit else s


def parse_pe(data):
    """pefile.PE for the bytes, or None when pefile isn't installed or the bytes aren't a PE file."""
    try:
        import pefile
    except ImportError:
        return None
    try:
        return pefile.PE(data=data)
    except Exception:   # PEFormatError, AttributeError, and pefile's occasional others on malformed input
        return None


def raw_pe(data, pe):
    """The seven PE groups as raw objects ({} / [] for a non-PE file, like the dataset)."""
    if pe is None:
        return {"header": {}, "section": {}, "imports": {}, "exports": [], "datadirectories": [],
                "richheader": [], "pefilewarnings": []}
    import pefile
    out = {}

    # header
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    opt = {k: 0 for k in OPTIONAL}
    for k, attr in (("major_image_version", "MajorImageVersion"), ("minor_image_version", "MinorImageVersion"),
                    ("major_linker_version", "MajorLinkerVersion"), ("minor_linker_version", "MinorLinkerVersion"),
                    ("major_operating_system_version", "MajorOperatingSystemVersion"),
                    ("minor_operating_system_version", "MinorOperatingSystemVersion"),
                    ("major_subsystem_version", "MajorSubsystemVersion"), ("minor_subsystem_version", "MinorSubsystemVersion"),
                    ("sizeof_code", "SizeOfCode"), ("sizeof_headers", "SizeOfHeaders"), ("sizeof_image", "SizeOfImage"),
                    ("sizeof_initialized_data", "SizeOfInitializedData"), ("sizeof_uninitialized_data", "SizeOfUninitializedData"),
                    ("sizeof_stack_reserve", "SizeOfStackReserve"), ("sizeof_stack_commit", "SizeOfStackCommit"),
                    ("sizeof_heap_reserve", "SizeOfHeapReserve"), ("sizeof_heap_commit", "SizeOfHeapCommit"),
                    ("address_of_entrypoint", "AddressOfEntryPoint"), ("base_of_code", "BaseOfCode"),
                    ("image_base", "ImageBase"), ("section_alignment", "SectionAlignment"), ("checksum", "CheckSum"),
                    ("number_of_rvas_and_sizes", "NumberOfRvaAndSizes")):
        if k in opt:
            opt[k] = getattr(oh, attr, 0)
    opt["magic"] = oh.Magic
    opt["subsystem"] = pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN")
    opt["dll_characteristics"] = [k[25:] for k, v in oh.__dict__.items() if k.startswith("IMAGE_DLLCHARACTERISTICS_") and v]
    dos_dict = pe.DOS_HEADER.dump_dict()
    out["header"] = {
        "coff": {"timestamp": fh.TimeDateStamp,
                 "machine": pefile.MACHINE_TYPE.get(fh.Machine, "IMAGE_FILE_MACHINE_UNKNOWN"),
                 "number_of_sections": fh.NumberOfSections, "number_of_symbols": fh.NumberOfSymbols,
                 "sizeof_optional_header": fh.SizeOfOptionalHeader, "pointer_to_symbol_table": fh.PointerToSymbolTable,
                 "characteristics": [k[11:] for k, v in fh.__dict__.items() if k.startswith("IMAGE_FILE_") and v]},
        "optional": opt,
        "dos": {m: (dos_dict.get(m, {}).get("Value") or 0) for m in DOS_MEMBERS},
    }

    # section
    aoep = oh.AddressOfEntryPoint
    entry = ""
    for s in pe.sections:
        if s.contains_rva(aoep):
            entry = _dec(s.Name.strip(b"\x00")).lower()
    i = 0
    while entry == "" and i < len(pe.sections):
        if pe.sections[i].Characteristics & 0x20000000 > 0:
            entry = _dec(pe.sections[i].Name.strip(b"\x00")).lower()
        i += 1
    n = len(data)
    sections = [{"name": _dec(s.Name.strip(b"\x00")).lower(), "size": s.SizeOfRawData, "entropy": s.get_entropy(),
                 "vsize": s.Misc_VirtualSize, "size_ratio": s.SizeOfRawData / n,
                 "vsize_ratio": s.SizeOfRawData / max(s.Misc_VirtualSize, 1),
                 "props": [sc[10:] for sc, _ in pefile.section_characteristics if s.__dict__.get(sc)]}
                for s in pe.sections]
    overlay = {"size": 0, "size_ratio": 0, "entropy": 0}
    ov = pe.get_overlay()
    if ov is not None:
        overlay = {"size": len(ov), "size_ratio": len(ov) / n, "entropy": _entropy_bytes(ov)}
    out["section"] = {"entry": entry, "sections": sections, "overlay": overlay}

    # imports
    imports = {}
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []:
        dll = _dec(e.dll)
        imports[dll] = []
        for lib in e.imports:
            if lib.name is not None and len(lib.name):
                imports[dll].append(_dec(lib.name, 10000))
            elif lib.ordinal is not None:
                imports[dll].append(f"{dll}:ordinal{lib.ordinal}")
    out["imports"] = imports

    # exports
    exports = []
    ed = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    for sym in (ed.symbols if ed is not None else []):
        if sym.name is not None and len(sym.name):
            exports.append(_dec(sym.name, 10000))
        elif sym.ordinal is not None:
            exports.append(f"ordinal{sym.ordinal}")
    out["exports"] = exports

    # data directories
    dd = [{"has_relocs": int(pe.has_relocs()), "has_dynamic_relocs": int(pe.has_dynamic_relocs())}]
    for d in oh.DATA_DIRECTORY:
        dd.append({"name": str(d.name).replace("IMAGE_DIRECTORY_ENTRY_", ""), "size": d.Size,
                   "virtual_address": d.VirtualAddress})
    out["datadirectories"] = dd

    # rich header
    out["richheader"] = list(pe.RICH_HEADER.values) if pe.RICH_HEADER is not None else []

    # pefile warnings, normalized to the dataset's list
    norm = set()
    for w in set(pe.get_warnings()):
        hit = next((s for s in _WARN_SUFFIXES if w.endswith(s)), None)
        if hit is not None:
            norm.add("..." + hit)
            continue
        hit = next((p for p in _WARN_PREFIXES if w.startswith(p)), None)
        if hit is not None:
            norm.add(hit + "...")
    out["pefilewarnings"] = sorted(norm)
    return out


def file_vector(data):
    """The 2560-feature vector of a file's bytes."""
    pe = parse_pe(data) if data[:2] == b"MZ" else None
    raw = base.raw_features(data, is_pe=pe is not None)
    raw.update(raw_pe(data, pe))
    # the model was trained on float32 features: round the same way so values at a split go the same side
    return array("f", vector(raw)).tolist()

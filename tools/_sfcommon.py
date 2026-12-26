"""Shared helpers for the StarForce 5.9x analysis toolkit."""
import math
import pefile

SYSTEM_DLLS = {
    "kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
    "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll", "comctl32.dll",
    "comdlg32.dll", "ws2_32.dll", "wininet.dll", "crypt32.dll", "setupapi.dll",
    "iphlpapi.dll", "winusb.dll", "tapi32.dll", "msimg32.dll", "winscard.dll",
    "gdiplus.dll", "version.dll", "msvcrt.dll", "winmm.dll", "wintrust.dll",
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def section_name(sec) -> str:
    return sec.Name.rstrip(b"\x00").decode("latin1", "replace")


def load_pe(path: str) -> pefile.PE:
    return pefile.PE(path, fast_load=False)


def section_rows(pe: pefile.PE):
    """List of dicts describing each section with entropy + flags."""
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    rows = []
    for s in pe.sections:
        data = s.get_data()
        ch = s.Characteristics
        va = s.VirtualAddress
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        rows.append({
            "name": section_name(s),
            "vaddr": va,
            "vsize": s.Misc_VirtualSize,
            "rawsize": s.SizeOfRawData,
            "entropy": entropy(data),
            "exec": bool(ch & 0x20000000),
            "write": bool(ch & 0x80000000),
            "has_ep": va <= ep < va + vsz,
        })
    return rows


def import_dlls(pe: pefile.PE):
    """Return {dll_lower: [symbol names/ordinals]} for the import table."""
    out = {}
    pe.parse_data_directories()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for d in pe.DIRECTORY_ENTRY_IMPORT:
            dll = d.dll.decode("latin1", "replace")
            syms = []
            for imp in d.imports:
                if imp.name:
                    syms.append(imp.name.decode("latin1", "replace"))
                else:
                    syms.append("ord#%d" % imp.ordinal)
            out[dll.lower()] = syms
    return out


def export_symbols(pe: pefile.PE):
    """Return list of (ordinal, rva, name) exports, or []"""
    pe.parse_data_directories()
    out = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            out.append((e.ordinal, e.address,
                        e.name.decode("latin1", "replace") if e.name else None))
    return out

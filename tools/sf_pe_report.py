#!/usr/bin/env python3
"""sf_pe_report - dump the PE layout of a (possibly StarForce-protected) binary.

Sections with entropy, imports, exports, overlay, TLS. Read-only.

    python sf_pe_report.py <file.exe|file.dll>
"""
import sys
import os
import argparse
from _sfcommon import load_pe, section_rows, import_dlls, export_symbols, SYSTEM_DLLS


def report(path: str):
    pe = load_pe(path)
    ib = pe.OPTIONAL_HEADER.ImageBase
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print("FILE      :", path)
    print("SIZE      :", os.path.getsize(path))
    print("MACHINE   :", hex(pe.FILE_HEADER.Machine),
          "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86")
    print("IMAGEBASE :", hex(ib))
    print("ENTRYPOINT: rva=%s va=%s" % (hex(ep), hex(ib + ep)))
    print("SECTIONS  :", pe.FILE_HEADER.NumberOfSections)

    print("\n%-10s %-10s %-10s %-10s %-8s %-4s %s" %
          ("NAME", "VADDR", "VSIZE", "RAWSIZE", "ENTROPY", "PERM", ""))
    for r in section_rows(pe):
        perm = ("X" if r["exec"] else "-") + ("W" if r["write"] else "-")
        tag = " <== EP" if r["has_ep"] else ""
        print("%-10s %-10s %-10s %-10s %-8.3f %-4s%s" %
              (r["name"], hex(r["vaddr"]), hex(r["vsize"]),
               hex(r["rawsize"]), r["entropy"], perm, tag))

    print("\n== IMPORTS ==")
    imps = import_dlls(pe)
    for dll, syms in imps.items():
        flag = "" if dll in SYSTEM_DLLS else "  <-- non-system"
        preview = ", ".join(syms[:8]) + (" ..." if len(syms) > 8 else "")
        print("  %-18s (%3d)%s  %s" % (dll, len(syms), flag, preview))

    exps = export_symbols(pe)
    if exps:
        print("\n== EXPORTS (%d) ==" % len(exps))
        for ordi, rva, name in exps[:40]:
            print("  ord=%-4d rva=%-10s %s" % (ordi, hex(rva), name or "<none>"))

    ov = pe.get_overlay_data_start_offset()
    if ov:
        print("\nOVERLAY   : start=%s bytes=%d" %
              (hex(ov), os.path.getsize(path) - ov))
    print("TLS       :", hasattr(pe, "DIRECTORY_ENTRY_TLS"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    report(a.file)

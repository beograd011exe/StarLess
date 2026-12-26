#!/usr/bin/env python3
"""sf_verify - sanity-check an unpacked/rebuilt PE.

Reports per-section entropy and disassembles the entry point and the start of
each exec section, so you can confirm the code decrypted into sane x86.

    python sf_verify.py <file.exe> [--count N]
"""
import sys
import argparse
from _sfcommon import load_pe, section_rows, section_name

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    HAVE_CS = True
except Exception:
    HAVE_CS = False


def disasm(pe, rva, nbytes, count):
    ib = pe.OPTIONAL_HEADER.ImageBase
    data = pe.get_memory_mapped_image()[rva:rva + nbytes]
    mode = CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)
    n = 0
    for ins in md.disasm(data, ib + rva):
        print("    %08x  %-18s %s %s" %
              (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        n += 1
        if n >= count:
            break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--count", type=int, default=12)
    a = ap.parse_args()
    pe = load_pe(a.file)
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint

    print("== section entropy (exec should be < 7.0 if decrypted) ==")
    ok = True
    for r in section_rows(pe):
        flag = ""
        if r["exec"]:
            flag = "  OK" if r["entropy"] < 7.0 else "  <-- STILL ENCRYPTED"
            if r["entropy"] >= 7.0:
                ok = False
        print("  %-10s entropy=%.3f %s%s" %
              (r["name"], r["entropy"], "EXEC" if r["exec"] else "", flag))

    if not HAVE_CS:
        print("\n(capstone not installed - skipping disassembly)")
        return 0 if ok else 1

    print("\n== disasm @ entry point rva %#x ==" % ep)
    disasm(pe, ep, 96, a.count)
    first_exec = next((s for s in pe.sections
                       if s.Characteristics & 0x20000000), None)
    if first_exec:
        rva = first_exec.VirtualAddress
        print("\n== disasm @ first exec section '%s' rva %#x ==" %
              (section_name(first_exec), rva))
        disasm(pe, rva, 96, a.count)

    print("\nVERDICT:", "code looks decrypted" if ok else
          "some exec sections still encrypted")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

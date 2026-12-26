#!/usr/bin/env python3
"""sf_iat_scan - how many indirect calls land in the normal import table?

Scans exec sections for `call/jmp dword ptr [disp32]` (FF15/FF25) and checks
each target against the PE's import thunks. High coverage => the IAT is normal
and a disassembler already names everything (no rebuild needed). Low coverage
=> StarForce reroutes imports and they must be reconstructed from a live
process (see sf_iat_rebuild.py).

    python sf_iat_scan.py <file.exe>
"""
import sys
import argparse
from collections import Counter
from _sfcommon import load_pe, section_name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--show", type=int, default=15)
    a = ap.parse_args()
    pe = load_pe(a.file)
    ib = pe.OPTIONAL_HEADER.ImageBase

    pe.parse_data_directories()
    iat = {}   # absolute VA of thunk slot -> name
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for d in pe.DIRECTORY_ENTRY_IMPORT:
            dll = d.dll.decode("latin1", "replace")
            for imp in d.imports:
                nm = imp.name.decode("latin1", "replace") if imp.name \
                    else "ord#%d" % imp.ordinal
                iat[imp.address] = "%s!%s" % (dll, nm)
    print("import thunks in table:", len(iat))

    in_iat = 0
    out = 0
    out_targets = Counter()
    named = Counter()
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        data = s.get_data()
        base = ib + s.VirtualAddress
        i = 0
        n = len(data)
        while i < n - 6:
            if data[i] == 0xFF and data[i + 1] in (0x15, 0x25):
                disp = int.from_bytes(data[i + 2:i + 6], "little")
                if disp in iat:
                    in_iat += 1
                    named[iat[disp]] += 1
                    i += 6
                    continue
                elif ib <= disp < ib + pe.OPTIONAL_HEADER.SizeOfImage:
                    out += 1
                    out_targets[disp] += 1
                    i += 6
                    continue
            i += 1

    total = in_iat + out
    print("FF15/FF25 indirect calls: %d" % total)
    if total:
        print("  resolved via import table: %d (%.1f%%)" %
              (in_iat, 100.0 * in_iat / total))
        print("  NOT in import table      : %d (%.1f%%)" %
              (out, 100.0 * out / total))
    print("\ntop named imports by call count:")
    for name, c in named.most_common(a.show):
        print("  %5d  %s" % (c, name))
    if out:
        print("\ntop unresolved targets (possible SF thunks):")
        for va, c in out_targets.most_common(a.show):
            print("  %5d  -> %#010x" % (c, va))


if __name__ == "__main__":
    main()

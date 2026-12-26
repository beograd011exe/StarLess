#!/usr/bin/env python3
"""sf_rebuild - splice decrypted section dumps back into the host PE.

Takes the original StarForce-protected exe and the section dumps produced by
sf_rpm_dump.py, and overwrites each section's raw bytes with the decrypted
in-memory bytes. The result is a normal-looking PE that loads in Ghidra/IDA
with correct code at the correct RVAs.

    python sf_rebuild.py <original.exe> <dumpdir> [-o out.exe]

NOTE: the rebuilt image is for STATIC ANALYSIS only. It will not run: the
import thunks are resolved by the StarForce runtime at load, and the dongle/
server checks are untouched. Sections that are zero-filled in memory (.rsrc,
.ps4, runtime scratch) keep their original on-disk bytes.
"""
import os
import sys
import glob
import math
import argparse
import pefile

SKIP_NAMES = {".rsrc", ".ps4", ".discard"}


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = [0] * 256
    for x in b:
        c[x] += 1
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c if v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("original")
    ap.add_argument("dumpdir")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    out = a.out or os.path.splitext(a.original)[0] + "_dump.exe"

    pe = pefile.PE(a.original)
    blob = bytearray(open(a.original, "rb").read())

    # A memory dump keeps the base it was captured at: the code's absolute
    # operands were relocated to that base. Set the rebuilt PE's ImageBase to
    # it (from the dump manifest) so every absolute reference resolves in a
    # disassembler. Leaving it at the original 0x400000 would skew every ref.
    man = os.path.join(a.dumpdir, "manifest.txt")
    cap_base = None
    if os.path.isfile(man):
        for ln in open(man):
            if ln.startswith("imagebase="):
                cap_base = int(ln.split("=", 1)[1].strip(), 16)
    if cap_base and cap_base != pe.OPTIONAL_HEADER.ImageBase:
        lfanew = int.from_bytes(blob[0x3c:0x40], "little")
        ib_off = lfanew + 0x18 + 0x1c      # PE32 OptionalHeader.ImageBase
        blob[ib_off:ib_off + 4] = cap_base.to_bytes(4, "little")
        print("  [base] ImageBase %#x -> %#x (capture base)" %
              (pe.OPTIONAL_HEADER.ImageBase, cap_base))

    spliced = 0
    for i, s in enumerate(pe.sections):
        name = s.Name.rstrip(b"\x00").decode("latin1", "replace")
        hits = glob.glob(os.path.join(a.dumpdir, "%02d_*.bin" % i))
        if not hits:
            print("  [skip] %2d %-10s no dump" % (i, name))
            continue
        mem = open(hits[0], "rb").read()
        raw_off = s.PointerToRawData
        raw_sz = s.SizeOfRawData
        exec_ = bool(s.Characteristics & 0x20000000)
        e = entropy(mem[:raw_sz] if raw_sz else mem)

        if name in SKIP_NAMES:
            print("  [keep] %2d %-10s (zero/scratch in memory, orig kept)" % (i, name))
            continue
        if not exec_ and e < 0.3:
            print("  [keep] %2d %-10s (dumped bytes ~empty e=%.2f)" % (i, name, e))
            continue
        if raw_sz == 0:
            print("  [keep] %2d %-10s (no raw space in file)" % (i, name))
            continue

        chunk = mem[:raw_sz].ljust(raw_sz, b"\x00")
        blob[raw_off:raw_off + raw_sz] = chunk
        print("  [splice] %2d %-10s raw_off=%#08x raw_sz=%#x e=%.3f %s"
              % (i, name, raw_off, raw_sz, e, "EXEC" if exec_ else ""))
        spliced += 1

    with open(out, "wb") as f:
        f.write(blob)
    pe.close()
    print("\nspliced %d sections -> %s (%d bytes)" % (spliced, out, len(blob)))
    print("load in Ghidra/IDA at image base 0x400000; code RVAs are correct.")


if __name__ == "__main__":
    main()

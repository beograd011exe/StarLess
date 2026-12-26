#!/usr/bin/env python3
"""sf_unpack_runtime - recover the StarForce runtime engine from its UPX shell.

The StarForce 5.9x runtime DLL (e.g. cyvywuwi.dll) ships UPX-packed. This
unpacks it and maps the exposed ProtectSDK API so the engine can be analysed
statically. Requires `upx` on PATH.

    python sf_unpack_runtime.py <runtime.dll> [-o out.dll]
"""
import sys
import os
import argparse
import shutil
import subprocess
from _sfcommon import load_pe, section_rows, export_symbols, section_name


def is_upx(path: str) -> bool:
    pe = load_pe(path)
    names = {section_name(s).upper() for s in pe.sections}
    return any(n.startswith("UPX") for n in names) or {"UPX0", "UPX1"} & names


def unpack(path: str, out: str) -> bool:
    upx = shutil.which("upx")
    if not upx:
        print("ERROR: upx not on PATH; install UPX to unpack the runtime")
        return False
    shutil.copyfile(path, out)
    r = subprocess.run([upx, "-d", out], capture_output=True, text=True)
    if r.returncode != 0:
        # tampered UPX header is common on protectors; report and keep copy
        print("upx -d failed (header may be tampered):")
        print(r.stderr.strip() or r.stdout.strip())
        return False
    return True


def map_sdk(path: str):
    pe = load_pe(path)
    print("\n== UNPACKED RUNTIME:", path, "==")
    print("size:", os.path.getsize(path))
    core = [r for r in section_rows(pe)
            if r["name"] in (".core", ".ps4") or r["rawsize"] > 0x100000]
    for r in core:
        print("  engine section %-8s vaddr=%s vsize=%s raw=%s entropy=%.3f"
              % (r["name"], hex(r["vaddr"]), hex(r["vsize"]),
                 hex(r["rawsize"]), r["entropy"]))
    exps = export_symbols(pe)
    print("\n  ProtectSDK API (%d exports):" % len(exps))
    for ordi, rva, name in sorted(exps):
        print("    ord=%-3d rva=%-10s %s" % (ordi, hex(rva), name or "<none>"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll")
    ap.add_argument("-o", "--out", help="output path (default: <name>_unpacked.dll)")
    a = ap.parse_args()

    out = a.out or os.path.splitext(a.dll)[0] + "_unpacked.dll"
    if is_upx(a.dll):
        print("UPX shell detected -> unpacking to", out)
        if not unpack(a.dll, out):
            return 1
    else:
        print("no UPX shell; copying as-is to", out)
        shutil.copyfile(a.dll, out)
    map_sdk(out)
    print("\nDone ->", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

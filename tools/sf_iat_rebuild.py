#!/usr/bin/env python3
"""sf_iat_rebuild - resolve StarForce's redirected import thunks (live).

StarForce routes every API call through its own thunk table (not the PE import
directory). This recovers the real import for each thunk slot:

  1. launch the target, wait for it to decrypt,
  2. collect the thunk-slot addresses the code calls (FF15/FF25 targets),
  3. read each slot's resolved pointer from the live process,
  4. resolve the pointer to module!export using the live modules' export
     tables,
  5. emit  work/iat_map.txt  and  work/ghidra_label_iat.py .

Load SigmaPlus_dump.exe in Ghidra, run the emitted script, and every call
site shows its real API. For analysis only; nothing here makes the image run.

    python sf_iat_rebuild.py <target.exe> [--outdir work]
"""
import os
import sys
import time
import argparse
import ctypes as C
from ctypes import wintypes as W
import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sf_rpm_dump import Target, parse_sections, ep_entropy, k32, psapi  # noqa

IMAGE_BASE = 0x400000

psapi.GetModuleBaseNameA.argtypes = [W.HANDLE, W.HMODULE, C.c_char_p, W.DWORD]


class MODULEINFO(C.Structure):
    _fields_ = [("lpBaseOfDll", C.c_void_p),
                ("SizeOfImage", W.DWORD),
                ("EntryPoint", C.c_void_p)]


psapi.GetModuleInformation.argtypes = [W.HANDLE, W.HMODULE,
                                       C.POINTER(MODULEINFO), W.DWORD]


def rstr(t, addr, maxlen=128):
    b = t.read(addr, maxlen)
    nul = b.find(b"\x00")
    return b[:nul if nul >= 0 else maxlen].decode("latin1", "replace")


def module_exports(t, base, name):
    """{absolute_addr: 'mod!export'} for one module read over RPM."""
    out = {}
    hdr = t.read(base, 0x1000)
    if hdr[:2] != b"MZ":
        return out
    lfanew = int.from_bytes(hdr[0x3c:0x40], "little")
    opt = lfanew + 0x18
    magic = int.from_bytes(hdr[opt:opt + 2], "little")
    dd = opt + (0x60 if magic == 0x10b else 0x70)
    exp_rva = int.from_bytes(hdr[dd:dd + 4], "little")
    exp_sz = int.from_bytes(hdr[dd + 4:dd + 8], "little")
    if not exp_rva:
        return out
    ed = t.read(base + exp_rva, 40)
    nfunc = int.from_bytes(ed[0x14:0x18], "little")
    nname = int.from_bytes(ed[0x18:0x1c], "little")
    af = int.from_bytes(ed[0x1c:0x20], "little")
    an = int.from_bytes(ed[0x20:0x24], "little")
    ao = int.from_bytes(ed[0x24:0x28], "little")
    if min(nfunc, nname) == 0 or max(nfunc, nname) > 100000:
        return out
    funcs = t.read(base + af, nfunc * 4)
    names = t.read(base + an, nname * 4)
    ords_ = t.read(base + ao, nname * 2)
    for i in range(nname):
        name_rva = int.from_bytes(names[i * 4:i * 4 + 4], "little")
        oi = int.from_bytes(ords_[i * 2:i * 2 + 2], "little")
        if oi >= nfunc:
            continue
        frva = int.from_bytes(funcs[oi * 4:oi * 4 + 4], "little")
        if exp_rva <= frva < exp_rva + exp_sz:
            continue  # forwarder
        fn = rstr(t, base + name_rva, 96)
        out[base + frva] = "%s!%s" % (name, fn)
    return out


def collect_thunk_slots(dump_path):
    """Static-VA set of FF15/FF25 [disp32] targets inside the image."""
    pe = pefile.PE(dump_path)
    ib = pe.OPTIONAL_HEADER.ImageBase
    lo, hi = ib, ib + pe.OPTIONAL_HEADER.SizeOfImage
    slots = set()
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        d = s.get_data()
        i, n = 0, len(d)
        while i < n - 6:
            if d[i] == 0xFF and d[i + 1] in (0x15, 0x25):
                disp = int.from_bytes(d[i + 2:i + 6], "little")
                if lo <= disp < hi:
                    slots.add(disp)
                i += 6
            else:
                i += 1
    pe.close()
    return slots


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--dump", help="rebuilt dump exe (for slot list); "
                    "default <target dir>/../work/SigmaPlus_dump.exe")
    ap.add_argument("--outdir", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "work"))
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--dump-base", type=lambda x: int(x, 0), default=0xa20000,
                    help="image base the dump was captured at; the thunk "
                    "operands in the code are absolute for this base")
    a = ap.parse_args()

    dump = a.dump or os.path.join(a.outdir, "SigmaPlus_dump.exe")
    if not os.path.isfile(dump):
        print("[!] need the rebuilt dump for the slot list:", dump)
        return 1
    slots = collect_thunk_slots(dump)
    print("[*] %d distinct thunk slots referenced by code" % len(slots))

    import subprocess
    tgt = os.path.abspath(a.target)
    print("[*] launching:", tgt)
    proc = subprocess.Popen([tgt], cwd=os.path.dirname(tgt))
    time.sleep(0.5)
    t = Target(proc.pid)
    base = None
    for _ in range(100):
        base = t.base()
        if base:
            break
        time.sleep(0.05)
    print("[*] live image base %#x (static %#x)" % (base, IMAGE_BASE))

    # wait for decryption so the runtime has filled the thunk table
    _, secs = parse_sections(t, base)
    t0 = time.time()
    while time.time() - t0 < a.timeout:
        if ep_entropy(t, base, secs) < 7.0:
            break
        time.sleep(0.2)
    time.sleep(0.8)
    print("[*] decrypted; building module export map")

    # enumerate modules + export maps
    arr = (W.HMODULE * 2048)()
    need = W.DWORD()
    psapi.EnumProcessModulesEx(t.h, arr, C.sizeof(arr), C.byref(need), 0x03)
    count = need.value // C.sizeof(W.HMODULE)
    exports = {}
    ranges = []
    for i in range(count):
        hm = arr[i]
        nb = C.create_string_buffer(260)
        psapi.GetModuleBaseNameA(t.h, hm, nb, 260)
        mname = nb.value.decode("latin1", "replace")
        mi = MODULEINFO()
        psapi.GetModuleInformation(t.h, hm, C.byref(mi), C.sizeof(mi))
        mbase = int(mi.lpBaseOfDll)
        ranges.append((mbase, mbase + mi.SizeOfImage, mname))
        exports.update(module_exports(t, mbase, mname))
    ranges.sort()
    print("[*] %d modules, %d named exports" % (count, len(exports)))

    def containing(addr):
        for lo, hi, nm in ranges:
            if lo <= addr < hi:
                return nm, addr - lo
        return None, 0

    # The thunk operands captured from the dump are absolute addresses for the
    # dump-run base; read them at (operand + current_base - dump_base). The
    # rebuilt dump keeps that same base (sf_rebuild sets ImageBase to it), so
    # the label address IS the slot value - no rebasing.
    live_delta = base - a.dump_base
    resolved = {}        # slot VA -> name
    cloned = unresolved = 0
    for slot in slots:
        ptr = int.from_bytes(t.read(slot + live_delta, 4), "little")
        if ptr in exports:
            resolved[slot] = exports[ptr]            # points at the real export
        else:
            nm, off = containing(ptr)
            if nm:
                # inside a module but not at an export entry: usually a
                # StarForce on-the-fly obfuscated clone of the API
                resolved[slot] = "%s+%#x" % (nm, off)
                cloned += 1
            else:
                unresolved += 1
    t.kill()

    os.makedirs(a.outdir, exist_ok=True)
    mp = os.path.join(a.outdir, "iat_map.txt")
    with open(mp, "w") as f:
        for slot in sorted(resolved):
            f.write("%#010x\t%s\n" % (slot, resolved[slot]))
    gp = os.path.join(a.outdir, "ghidra_label_iat.py")
    with open(gp, "w") as f:
        f.write("# Ghidra: Window > Script Manager > run this on the dump.\n")
        f.write("# Labels each StarForce thunk slot with its real import.\n")
        f.write("fm = currentProgram.getFunctionManager()\n")
        f.write("st = currentProgram.getSymbolTable()\n")
        f.write("af = currentProgram.getAddressFactory().getDefaultAddressSpace()\n")
        f.write("rows = [\n")
        for slot in sorted(resolved):
            safe = resolved[slot].replace("!", "__").replace("+", "_plus_")
            f.write("  (%#x, %r),\n" % (slot, safe))
        f.write("]\n")
        f.write("for va, name in rows:\n")
        f.write("    a = af.getAddress(va)\n")
        f.write("    try:\n")
        f.write("        createLabel(a, 'IAT_'+name, True)\n")
        f.write("    except Exception as e:\n")
        f.write("        print('skip', hex(va), e)\n")
        f.write("print('labeled', len(rows), 'thunk slots')\n")

    named = sum(1 for v in resolved.values() if "!" in v)
    print("[+] resolved %d/%d slots: %d exact export, %d SF-cloned (module+off, "
          "need canonical-trace matching), %d unknown"
          % (len(resolved), len(slots), named, cloned, unresolved))
    print("[+] wrote", mp)
    print("[+] wrote", gp)
    return 0


if __name__ == "__main__":
    sys.exit(main())

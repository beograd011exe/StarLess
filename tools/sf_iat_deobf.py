#!/usr/bin/env python3
"""sf_iat_deobf - fully name StarForce thunks by following the call chain.

sf_iat_rebuild names the slots whose pointer is already a real export. The
rest point into the program's own import jump-thunks
(`call [slot] -> thunk: jmp [__imp] -> __imp: realAPI`) or at internal
functions. This walks that chain (jmp [abs] / jmp rel8/rel32 / direct export)
up to a few hops and recovers the real import, live and read-only.

If a build genuinely obfuscates the API bodies (StarForce "on-the-fly clones",
~20 mutation rules), chain-following stops at the clone and the slot is
reported as a clone needing canonical-trace matching (see docs/references.md);
this ProActive sample does not clone, so chain-following resolves it.

    python sf_iat_deobf.py <target.exe> [--dump-base 0xa20000] [--outdir work]
"""
import os
import sys
import time
import struct
import argparse
import ctypes as C
from ctypes import wintypes as W

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sf_rpm_dump import Target, parse_sections, ep_entropy, psapi  # noqa
from sf_iat_rebuild import collect_thunk_slots, module_exports, MODULEINFO  # noqa


def u32(b):
    return struct.unpack("<I", b)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--dump", help="rebuilt dump exe (slot list source)")
    ap.add_argument("--outdir", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "work"))
    ap.add_argument("--dump-base", type=lambda x: int(x, 0), default=0xa20000)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--depth", type=int, default=6)
    a = ap.parse_args()

    dump = a.dump or os.path.join(a.outdir, "SigmaPlus_dump.exe")
    slots = sorted(collect_thunk_slots(dump))
    print("[*] %d thunk slots" % len(slots))

    import subprocess
    tgt = os.path.abspath(a.target)
    proc = subprocess.Popen([tgt], cwd=os.path.dirname(tgt))
    time.sleep(0.5)
    t = Target(proc.pid)
    base = None
    for _ in range(100):
        base = t.base()
        if base:
            break
        time.sleep(0.05)
    _, secs = parse_sections(t, base)
    t0 = time.time()
    while time.time() - t0 < a.timeout:
        if ep_entropy(t, base, secs) < 7.0:
            break
        time.sleep(0.2)
    time.sleep(0.8)
    delta = base - a.dump_base

    arr = (W.HMODULE * 2048)()
    need = W.DWORD()
    psapi.EnumProcessModulesEx(t.h, arr, C.sizeof(arr), C.byref(need), 0x03)
    exports = {}
    ranges = []
    for i in range(need.value // C.sizeof(W.HMODULE)):
        hm = arr[i]
        nb = C.create_string_buffer(260)
        psapi.GetModuleBaseNameA(t.h, hm, nb, 260)
        mn = nb.value.decode("latin1", "replace")
        mi = MODULEINFO()
        psapi.GetModuleInformation(t.h, hm, C.byref(mi), C.sizeof(mi))
        b = int(mi.lpBaseOfDll)
        ranges.append((b, b + mi.SizeOfImage, mn))
        exports.update(module_exports(t, b, mn))
    ranges.sort()
    print("[*] %d modules, %d exports" % (len(ranges), len(exports)))

    exe_lo = exe_hi = None
    for lo, hi, nm in ranges:
        if nm.lower().endswith(".exe"):
            exe_lo, exe_hi = lo, hi

    def containing(addr):
        for lo, hi, nm in ranges:
            if lo <= addr < hi:
                return nm, addr - lo
        return None, 0

    def follow(addr, depth, seen):
        if depth <= 0 or addr in seen:
            return None
        seen.add(addr)
        if addr in exports:
            return exports[addr]
        b = t.read(addr, 8)
        if not b or b == b"\x00" * 8:
            return None
        # jmp dword ptr [disp32]
        if b[0] == 0xFF and b[1] == 0x25:
            nxt = u32(t.read(u32(b[2:6]), 4))
            return follow(nxt, depth - 1, seen)
        # jmp rel32
        if b[0] == 0xE9:
            rel = struct.unpack("<i", b[1:5])[0]
            return follow(addr + 5 + rel, depth - 1, seen)
        # jmp rel8
        if b[0] == 0xEB:
            rel = struct.unpack("<b", b[1:2])[0]
            return follow(addr + 2 + rel, depth - 1, seen)
        return None  # a real function body (API export handled above, else internal)

    def sfvm_tag(addr):
        """StarForce virtualized-import stub? Returns the K constant or None.
        Shape: call <disp>; call $+5; pop esi; add esi,K  (-> SF VM dispatch)."""
        b = t.read(addr, 17)
        if len(b) >= 17 and b[0] == 0xE8 and b[5] == 0xE8 and \
           u32(b[6:10]) == 0 and b[10] == 0x5E and b[11] == 0x81 and b[12] == 0xC6:
            return u32(b[13:17])
        return None

    resolved = {}       # slot VA -> name
    named = chained = internal = sfvm = unknown = 0
    for s in slots:
        ptr = u32(t.read(s + delta, 4))
        if ptr in exports:
            resolved[s] = exports[ptr]
            named += 1
            continue
        r = follow(ptr, a.depth, set())
        if r:
            resolved[s] = r
            chained += 1
            continue
        k = sfvm_tag(ptr)
        if k is not None:
            # redirected through StarForce's VM dispatcher; real name needs
            # dynamic VM tracing (see docs/references.md). Tag stably by K.
            resolved[s] = "SFVM_k%08x" % k
            sfvm += 1
            continue
        nm, off = containing(ptr)
        if nm and nm.lower().endswith(".exe"):
            resolved[s] = "%s+%#x" % (nm, off)  # internal routine / callback
            internal += 1
        elif nm:
            resolved[s] = "SFVM_%s+%#x" % (nm, off)
            sfvm += 1
        else:
            unknown += 1
    t.kill()

    total_api = named + chained
    print("[+] %d/%d slots -> real API (%d direct, %d via chain); "
          "%d StarForce-VM-virtualized, %d exe-internal, %d unknown"
          % (total_api, len(slots), named, chained, sfvm, internal, unknown))

    os.makedirs(a.outdir, exist_ok=True)
    mp = os.path.join(a.outdir, "iat_map.txt")
    with open(mp, "w") as f:
        for s in sorted(resolved):
            f.write("%#010x\t%s\n" % (s, resolved[s]))
    gp = os.path.join(a.outdir, "ghidra_label_iat.py")
    with open(gp, "w") as f:
        f.write("# Ghidra Script Manager > run on the dump (base %#x).\n"
                % a.dump_base)
        f.write("rows = [\n")
        for s in sorted(resolved):
            safe = resolved[s].replace("!", "__").replace("+", "_plus_")
            f.write("  (%#x, %r),\n" % (s, safe))
        f.write("]\n")
        f.write("for va, name in rows:\n")
        f.write("    try: createLabel(toAddr(va), 'IAT_'+name, True)\n")
        f.write("    except Exception as e: print('skip', hex(va), e)\n")
        f.write("print('labeled', len(rows))\n")
    print("[+] wrote", mp, "and", gp)


if __name__ == "__main__":
    main()

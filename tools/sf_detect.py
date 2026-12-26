#!/usr/bin/env python3
"""sf_detect - fingerprint StarForce 5.9x ProtectionStudio protection.

Scores a PE against the StarForce DLL-protection signature and names the
bootstrap runtime DLL. Read-only, no execution.

    python sf_detect.py <file.exe> [--dir <install_dir>]

Exit 0 = StarForce detected, 1 = not detected, 2 = error.

Signature (StarForce 5.9x, cyvywuwi-style user-mode protection):
  * section names repeat (.text/.rdata appear multiple times)
  * exec sections high entropy (encrypted at rest)
  * entry point lands inside a high-entropy exec section
  * a ".psN" marker section (.ps0.. .ps9), often with raw size 0
  * exactly one non-system import DLL, importing a single ordinal (the
    PSM_0 bootstrap) - that DLL is the StarForce runtime
  * if that DLL resolves on disk and unpacks, it exports the ProtectSDK
    API (PSC_* / PSM_* / ProtectSdkVersion) -> definitive
"""
import sys
import os
import argparse
from collections import Counter
from _sfcommon import (load_pe, section_rows, import_dlls, export_symbols,
                       SYSTEM_DLLS)

PS_API_PREFIXES = ("PSC_", "PSM_", "PSA_")


def analyze(path: str, install_dir: str | None = None):
    pe = load_pe(path)
    rows = section_rows(pe)
    imps = import_dlls(pe)

    hits = []       # (points, reason)
    runtime_dll = None

    names = [r["name"] for r in rows]
    repeats = {n: c for n, c in Counter(names).items() if c > 1 and n}
    if repeats:
        hits.append((20, "repeated section names: " +
                     ", ".join("%sx%d" % (k, v) for k, v in repeats.items())))

    exec_rows = [r for r in rows if r["exec"]]
    if exec_rows:
        mean_e = sum(r["entropy"] for r in exec_rows) / len(exec_rows)
        high = [r for r in exec_rows if r["entropy"] > 7.5]
        if mean_e > 7.8:
            hits.append((15, "exec sections encrypted (mean entropy %.2f)" % mean_e))
        elif high:
            hits.append((8, "%d exec section(s) high entropy" % len(high)))

    ep_row = next((r for r in rows if r["has_ep"]), None)
    if ep_row and ep_row["entropy"] > 7.5:
        hits.append((20, "entry point in encrypted section '%s' (entropy %.2f)"
                     % (ep_row["name"], ep_row["entropy"])))

    ps_marker = [r for r in rows if len(r["name"]) == 4 and
                 r["name"].startswith(".ps") and r["name"][3].isdigit()]
    for r in ps_marker:
        tail = " (raw size 0)" if r["rawsize"] == 0 else ""
        hits.append((20, "StarForce marker section '%s'%s" % (r["name"], tail)))

    base = install_dir or os.path.dirname(os.path.abspath(path))
    nonsys = {d: s for d, s in imps.items() if d not in SYSTEM_DLLS}

    # definitive: the runtime is the imported non-system DLL that exports the
    # ProtectSDK API. Test each candidate on disk - names vary per sample
    # (cyvywuwi.dll here), so never trust the name or import count alone.
    sdk_confirmed = False
    for dll in nonsys:
        cand = os.path.join(base, dll)
        if not os.path.isfile(cand):
            continue
        try:
            exps = export_symbols(load_pe(cand))  # exports survive the UPX shell
        except Exception:
            continue
        api = [n for _, _, n in exps if n and n.startswith(PS_API_PREFIXES)]
        verget = [n for _, _, n in exps if n and "ProtectSdkVersion" in n]
        if api or verget:
            runtime_dll = dll
            sdk_confirmed = True
            hits.append((40, "runtime '%s' exports ProtectSDK API "
                         "(%d PS* symbols%s) - DEFINITIVE"
                         % (dll, len(api),
                            ", ProtectSdkVersion" if verget else "")))
            break

    # fallback (name guess only): single-ordinal bootstrap import heuristic
    if not runtime_dll:
        bootstrap = {d: s for d, s in nonsys.items() if len(s) == 1}
        if bootstrap:
            cand = min(bootstrap, key=lambda d: len(bootstrap[d]))
            runtime_dll = cand
            hits.append((25, "single-ordinal bootstrap import '%s' (%s) "
                         "- unconfirmed (runtime not found on disk)"
                         % (cand, bootstrap[cand][0])))

    score = sum(p for p, _ in hits)
    return {
        "score": score,
        "hits": hits,
        "runtime_dll": runtime_dll,
        "sdk_confirmed": sdk_confirmed,
        "sections": len(rows),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--dir", help="install dir to locate the runtime DLL")
    a = ap.parse_args()
    try:
        res = analyze(a.file, a.dir)
    except Exception as e:
        print("ERROR:", e)
        return 2

    print("Target :", a.file)
    print("Score  :", res["score"], "(>=60 strong, >=40 likely)")
    for pts, reason in sorted(res["hits"], reverse=True):
        print("  +%-3d %s" % (pts, reason))
    if res["runtime_dll"]:
        print("Runtime DLL:", res["runtime_dll"],
              "[ProtectSDK confirmed]" if res["sdk_confirmed"] else "")

    if res["sdk_confirmed"] or res["score"] >= 60:
        print("\nVERDICT: StarForce 5.9x ProtectionStudio -> DETECTED")
        return 0
    if res["score"] >= 40:
        print("\nVERDICT: likely StarForce / section-encrypting protector")
        return 0
    print("\nVERDICT: no StarForce signature")
    return 1


if __name__ == "__main__":
    sys.exit(main())

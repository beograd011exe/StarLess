# starforce-unwrap

Static + dynamic analysis toolkit for **StarForce 5.9x "ProtectionStudio"**
protected Windows executables (the modern user-mode, DLL-based tier — no
kernel driver).

This is a reverse-engineering / security-research project: it documents how
the protector works and recovers the **decrypted code image** of a protected
binary for static analysis. It is **not** a crack, loader, or license tool.

## What it does

- **Fingerprint** a PE as StarForce 5.9x and name its runtime DLL.
- **Unpack** the StarForce runtime engine (ships UPX-shelled) and map its
  ProtectSDK API.
- **Dump** the decrypted host image with a stealth external dumper
  (`ReadProcessMemory`, no hooks/injection — Frida inline hooks trip the SF
  integrity CRC), then rebuild a PE for loading into Ghidra/IDA.
- **Document** the protection model so the approach generalises to other
  samples using the same protection.

## Layout

```
tools/   analysis pipeline (python + pefile + capstone)
  sf_detect.py          fingerprint + score a PE, identify the runtime DLL
  sf_pe_report.py       section/entropy/import/export/overlay/TLS dump
  sf_unpack_runtime.py  UPX-unpack the runtime DLL, map the ProtectSDK API
  sf_rpm_dump.py        stealth live dump of the decrypted image (RPM, no hooks)
  sf_rebuild.py         splice decrypted dumps back into an analyzable PE
  sf_verify.py          entropy check + disassemble to confirm decryption
  sf_iat_scan.py        measure how many calls use the PE imports vs SF thunks
  sf_iat_rebuild.py     resolve SF's redirected thunks live -> Ghidra labels
  sf_iat_deobf.py       chain-follow to fully name imports; tag VM-virtualized ones
frida/   inline-hook experiment that FAILS on SF (kept as a documented dead end)
ghidra/  sf_verify.java - headless GhidraScript: apply IAT labels + verify
docs/
  protection-model.md            how StarForce 5.9x is structured (the signature)
  sigmaplus-case-study.md        worked example end to end
  references.md                  Synacktiv/Astroboon prior art + anti-analysis
  sfvm-virtualized-imports.md    the 1839 VM imports: state + completion paths
  vm-lifter-plan.md              phased plan to name the VM imports (research)
tests/   runnable self-checks (skip when no local sample)
samples/ work/   local-only, gitignored (proprietary binaries never committed)
```

## Quick start

```bash
pip install -r requirements.txt

# 1. identify + map the protection
python tools/sf_detect.py target.exe --dir <install_dir>
python tools/sf_unpack_runtime.py <runtime>.dll -o runtime_unpacked.dll

# 2. dump the decrypted image live, then rebuild + verify
python tools/sf_rpm_dump.py target.exe --all --settle 1.0 --outdir work/dump
python tools/sf_rebuild.py target.exe work/dump -o work/target_dump.exe
python tools/sf_verify.py work/target_dump.exe

# 3. (optional) recover StarForce's redirected imports as Ghidra labels
python tools/sf_iat_scan.py work/target_dump.exe        # confirm redirection
python tools/sf_iat_deobf.py target.exe                 # name imports + tag VM thunks
#   -> work/iat_map.txt + work/ghidra_label_iat.py (run the .py in Ghidra)
```

## Requirements

- Python 3.10+, `pefile`, `capstone`
- `upx` on PATH (runtime unpacking)
- Ghidra or IDA for post-dump static analysis
- Windows to run the live dumper (`sf_rpm_dump.py`)

## Legal & ethics

For interoperability, malware-analysis, and security-research purposes on
software you are licensed to run, on your own machine. The dumped image is a
non-runnable artifact for analysis (the protection's dongle/server checks are
not defeated and no license material is produced). Do not use this to
redistribute protected software or circumvent licensing. Sample binaries are
**not** included and are gitignored.

See [`docs/protection-model.md`](docs/protection-model.md) for the technical
writeup.

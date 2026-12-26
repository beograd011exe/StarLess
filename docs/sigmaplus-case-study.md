# Case study: unpacking `SigmaPlus.exe` (StarForce 5.91.2610.229)

End-to-end run of the toolkit against a real StarForce 5.9x target
(GsmServer SigmaPlus, an MTK/Qualcomm phone-service tool). Binaries are not
included; reproduce on your own licensed copy.

## 0. Identify

```
python tools/sf_detect.py SigmaPlus.exe --dir <install_dir>
```
```
Score  : 108
  +40  runtime 'cyvywuwi.dll' exports ProtectSDK API (12 PS* symbols, ProtectSdkVersion)
  +20  repeated section names: .textx5, .rdatax5, .datax2
  +20  entry point in encrypted section '.text' (entropy 8.00)
  +20  StarForce marker section '.ps4' (raw size 0)
  +8   4 exec section(s) high entropy
VERDICT: StarForce 5.9x ProtectionStudio -> DETECTED
```

## 1. Recover the runtime engine

`cyvywuwi.dll` is UPX-shelled; stock UPX removes it.

```
python tools/sf_unpack_runtime.py cyvywuwi.dll -o cyvywuwi_unpacked.dll
```

10.3 MB -> 21.7 MB. Exposes the ProtectSDK API and a 21 MB `.core` engine
section. See [protection-model.md](protection-model.md) for the API map.

## 2. Dump the decrypted image (the key step)

**Frida inline hooks do NOT work here.** `Interceptor.attach` patches the
runtime's function prologues; StarForce's code-integrity CRC detects the
change and aborts with:

> The application module ... has been modified. It may be damaged or infected
> by a virus.

So the dumper must not modify any code. `sf_rpm_dump.py` runs in a **separate
process** and only uses `OpenProcess` + `ReadProcessMemory` — no injection, no
hooks, no debugger — so neither the CRC nor the anti-debug checks fire.

```
python tools/sf_rpm_dump.py SigmaPlus.exe --all --settle 1.0 --outdir work/dump_all
```
```
[*] image base 0xa20000
[*] 15 sections, EP rva 0x18d8d7
[poll] t= 0.0s EP-section entropy=7.996
[poll] t= 0.5s EP-section entropy=6.257
[+] decryption detected (entropy 6.257)
[dump] .text  vaddr=0008b000 size=2801664 entropy=6.287 <EP>
...
```

Findings:

- StarForce decrypts **all code sections in bulk** during
  `PSC_StartInitialization` (entropy drops ~8.0 -> ~6.3 within 0.5 s), not
  lazily per page. One snapshot captures everything.
- Decryption happens **before** the dongle (WinSCard) / server (WININET)
  license check, so no dongle is needed to recover code. The process then
  stalls on the license-error dialog — a convenient, stable capture window.
- `.rsrc` and `.ps4` are zero-filled in memory at this point; their on-disk
  bytes are kept during rebuild.

## 3. Rebuild a static-analysis PE

```
python tools/sf_rebuild.py SigmaPlus.exe work/dump_all -o work/SigmaPlus_dump.exe
```

Splices the decrypted bytes back over the original file's section raw data (12
of 15 sections). Headers, import directory and `.rsrc` stay original.

## 4. Verify

```
python tools/sf_verify.py work/SigmaPlus_dump.exe
```
```
  .text  entropy=6.313 EXEC  OK
  .text  entropy=6.287 EXEC  OK   (entry point section)
  ...
== disasm @ first exec section '.text' rva 0x1000 ==
    00401000  55                 push ebp
    00401001  8bec               mov ebp, esp
    00401003  56                 push esi
...
VERDICT: code looks decrypted
```

The entry-point RVA (`0x18d8d7`) lands in an import-thunk table
(`jmp dword ptr [IAT]`); the real original entry is reached through it and can
be traced in Ghidra/IDA now that the code is plaintext.

## 5. Recover the redirected imports

The code calls APIs through a StarForce thunk table, not the PE import
directory:

```
python tools/sf_iat_scan.py work/SigmaPlus_dump.exe
  import thunks in table: 603
  FF15/FF25 indirect calls: 6831
  resolved via import table: 0 (0.0%)      <-- PE imports are a decoy
  NOT in import table      : 6831 (100.0%)
```

Resolve the real thunks live (read-only, external - same stealth channel):

```
python tools/sf_iat_rebuild.py SigmaPlus.exe
  [*] 2530 distinct thunk slots referenced by code
  [+] resolved 2489/2530 slots (600 exact export, 1889 module+off, 41 unknown)
  -> work/iat_map.txt, work/ghidra_label_iat.py
```

Then name them by following the call chains:

```
python tools/sf_iat_deobf.py SigmaPlus.exe
  [+] 644/2530 slots -> real API (600 direct, 44 via chain);
      1839 StarForce-VM-virtualized, 6 exe-internal, 41 unknown
```

Two tables emerge: 644 are the program's genuine imports (resolved to real
exports), and ~1839 are routed through StarForce's VM dispatcher in
`cyvywuwi.dll`'s `.core` (tagged `SFVM_k<K>`; see
[protection-model.md](protection-model.md) and [references.md](references.md)).

Load `SigmaPlus_dump.exe` in Ghidra and run `ghidra_label_iat.py` (Script
Manager) to label every thunk slot (e.g. `IAT_ADVAPI32.dll__GetTokenInformation`),
so each real-import call site reads as its API and each VM thunk is marked.

Verified headless (`ghidra/sf_verify.java`): 11,989 functions, 2489 slots
labeled, named call sites carry xrefs (`connect` x4, `RegOpenKeyExA` x9,
`InternetOpenA` x2), and the entry point resolves to `cyvywuwi.dll!PSM_0`.

> The thunk operands are absolute for the per-session load base (`0xa20000`
> here; pass `--dump-base` if yours differs). The slots only hold resolved
> pointers once the runtime has populated them, so this step reads them from
> the live process; it changes nothing and produces no license material.

## Result

`SigmaPlus_dump.exe` loads in Ghidra/IDA at base `0x400000` with correct code
at every RVA, and with the IAT map applied, named API calls throughout. It is a **non-runnable analysis artifact** — the import thunks
are resolved by the StarForce runtime at load and the dongle/server checks are
untouched; nothing here produces license material or a working copy.

## What is NOT recovered

If the build virtualized any functions into the `.core` VM, those appear as
calls into the runtime rather than inline x86. Devirtualizing them is a
separate effort (Tier C) and is not needed for the bulk of the application
code, which is plain encrypted-at-rest x86 recovered above.

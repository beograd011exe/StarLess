# StarForce 5.9x ProtectionStudio — Protection Model

Reconstructed from `SigmaPlus.exe` (StarForce `5.91.2610.229`) and its runtime
`cyvywuwi.dll`. This is the user-mode, DLL-based StarForce tier (no kernel
driver), as shipped on modern Windows.

## Components

| File | Role |
|---|---|
| `<target>.exe` | Host image. Code sections encrypted at rest. |
| `<random>.dll` (e.g. `cyvywuwi.dll`) | StarForce runtime engine. UPX-shelled, Authenticode-signed. |
| `<random>.x86` | Secondary loader payload (UPX, same compiler stamp). |
| `pcnsl.exe` | Protection console / helper (UPX). |

The runtime DLL name is randomised per build; **do not key off the name**.
Identify it as the imported non-system DLL that exports the ProtectSDK API.

## Host PE layout (the tells)

Observed on `SigmaPlus.exe` (PE32, ImageBase `0x400000`, 15 sections):

```
NAME       VADDR      VSIZE      RAWSIZE    ENTROPY  PERM
.text      0x1000     0x8a000    0x89e00    7.999    X-
.text      0x8b000    0x2ac000   0x2abe00   7.999    X-   <== entry point
.text      0x337000   0x2000     0x1600     6.411    X-   (SF bootstrap stub)
.text      0x339000   0x1f7000   0x1f6600   7.993    X-
.text      0x530000   0x1bf000   0x1bee00   7.997    X-
.rdata     0x6ef000   0xd3d000   ...        8.000    R-
...
.ps4       0x2a48000  0x1000     0x0        0.000    R-   (SF marker, raw size 0)
```

Signature features:

1. **Repeated section names** — `.text` x5, `.rdata` x5, `.data` x2. The
   original single code section is split and the copies renamed identically.
2. **Encrypted code** — exec sections at entropy ~8.0. Only the small
   `.text` @ `0x337000` (entropy ~6.4) is partly plaintext: the SF bootstrap.
3. **Entry point inside an encrypted section** — static disassembly at the
   EP is garbage; the page is decrypted at load.
4. **`.psN` marker section** — here `.ps4`, virtual size `0x1000`, **raw size
   0**. Runtime-populated protection scratch/IAT space.
5. **Single-ordinal bootstrap import** — the host imports exactly one symbol
   from the runtime DLL (`cyvywuwi.dll!ord#1` = `PSM_0`).

`sf_detect.py` scores these; ProtectSDK confirmation via the runtime's
exports is the definitive signal.

## Runtime DLL (`cyvywuwi.dll`) after UPX removal

Unpacks cleanly with stock `upx -d` (10.3 MB -> 21.7 MB). VS2005 C++.

```
.text   0x1000    code
.core   0x38000   0x1441000 raw  <-- 21 MB StarForce engine / VM + data
.rdata / .data / .tls / .rsrc / .reloc
```

`.tls` present → a TLS callback runs before the host entry point; this is
where the bootstrap stub (and anti-debug) come up first.

### Exposed ProtectSDK API

```
ord=1   PSM_0                                   <- bootstrap the host calls
ord=2   PSA_DummyFunction
ord=3   PSA_Uninitialize
ord=4   PSC_EnterGlobalCriticalSection
ord=5   PSC_FinishInitializationFailure
ord=6   PSC_FinishInitializationSuccess
ord=7   PSC_GetErrorInformation
ord=8   PSC_LeaveGlobalCriticalSection
ord=9   PSC_LoadString
ord=10  PSC_PerformInitializationAtValidLicense
ord=11  PSC_StartInitialization
ord=12  PSC_Uninitialize
ord=13  ProtectSdkVersion
```

`PS` = ProtectionStudio. `PSC_*` is the core init/license state machine,
`PSM_*` the module entry, `PSA_*` auxiliary.

## Runtime flow (reconstructed)

```
Windows loader maps host + runtime DLL
  -> runtime TLS callback: bring up SF engine, anti-debug, decrypt bootstrap
  -> host entry point (now-decrypted .text @0x337000 stub)
       -> PSC_StartInitialization        (engine spins up; sections decrypted)
       -> PSC_PerformInitializationAtValidLicense
                                          (dongle via WinSCard + server via
                                           WININET/WS2_32 + client_api.dll)
       -> PSC_FinishInitializationSuccess / ...Failure
  -> transfer to ORIGINAL OEP (real app, fully decrypted in memory)
```

**Unpacking leverage:** code sections are decrypted during
`PSC_StartInitialization`, *before* the dongle/server check in
`PSC_PerformInitializationAtValidLicense`. A dump taken at original OEP yields
the full decrypted image even without a valid license/dongle. The dumped
image is for static analysis only — it will not run (no dongle, imports
thunked through the runtime).

## Import redirection (IAT)

The PE import directory (here 603 entries across 25 DLLs, with real names) is
a **loader-facing decoy**: the application code never calls through it. Every
API call is `call/jmp dword ptr [abs]` into a StarForce thunk table the
runtime builds in `.rdata` (RVA `0x6ef000`). On `SigmaPlus.exe`: 6831 indirect
call sites reference 2530 distinct thunk slots, and **0%** of them hit the PE
import table.

- The thunk operands are absolute addresses for the (fixed, per-session) load
  base, so they are read directly from a dump of that run - not rebased to the
  PE's `0x400000`.
- The runtime fills each slot with the resolved API address (e.g. a slot holds
  `0x763dd640`, whose bytes `8b ff 55 8b ec` = the `mov edi,edi` hotpatch
  prologue of a live WinAPI export). Resolving all slots against the live
  modules' export tables recovers the names (`sf_iat_rebuild.py`: 2489/2530
  resolved - 600 exact exports, the rest module+offset).

Because the slots are only meaningful once the runtime has populated them, IAT
recovery is done live (read-only, external) and then applied to the static
dump as labels; the dump's own code is already decrypted and disassembles
without it.

There are in fact two thunk tables, and `sf_iat_deobf.py` separates them:

- **Program imports** (table in `.rdata` ~RVA `0x6ef000`): 644 slots resolve to
  real exports - directly (600) or by following the program's own
  `jmp [__imp_]` thunks one hop (44). These are the app's genuine Win32 usage
  (file, registry, sockets, crypto, WinUSB, WinSCard, WinINet).
- **StarForce-virtualized imports** (SF-managed table ~`0x1f3e000`): ~1839
  slots point at per-import stubs in `cyvywuwi.dll`'s `.core`:

  ```
  call 0x6c12b310          ; shared StarForce VM dispatcher
  call $+5 ; pop esi ; add esi, K
  ```

  The dispatcher runs the `.core` VM; there is no static formula from the stub
  to the real API (every stub routes into the same VM entry). These are tagged
  `SFVM_k<K>` and left for dynamic VM tracing (Tier-C). Note the application's
  own code is **not** virtualized - all 11,989 functions decompile as normal
  x86; only this subset of API calls is routed through the VM.

## Scope note

This is the StarForce **ProActive** tier (user-mode, no ring0 driver) — which
per Synacktiv's writeup has **no code virtualization** (unlike the older
StarForce *Disc* with its ring0 VM). So the whole application is plain
encrypted-at-rest x86 and is fully recovered by the section dump; there is no
VM bytecode to devirtualize.

The remaining obfuscation is in the imports: the IAT points to StarForce's
on-the-fly **obfuscated clones** of each API, so naming the ~1900 cloned
thunks (vs the ~600 that still point at real exports) is the open Tier-C task.
See [references.md](references.md) for the Astroboon canonical-trace method and
the anti-analysis catalogue.

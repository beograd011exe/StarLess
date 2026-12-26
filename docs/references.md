# References & prior art

## Eloi Vanderbeken (Synacktiv) — "How to develop an unpacker: The StarForce case" (Sthack 2017)

`unpacking_starforce_synacktiv.pdf`. The definitive public writeup; their
unpacker is **Astroboon** (injected DLL, no debug API, ~1200 lines of
StarForce-specific C). It confirms our target and fills in the hard parts.

### Confirms our findings

- **Tier = StarForce ProActive**: "Lighter protection (no r0, no VM)",
  licensing tools, used for shareware. This is our `SigmaPlus.exe`
  (user-mode, no kernel driver). The infamous *StarForce Disc* (ring0 driver
  + virtualization, "resisted crackers for 420 days") is a different product.
  **Consequence: no code virtualization — the whole app is recoverable x86.**
- Protection is layered: OEP hidden under the packer, API redirection, code
  redirection, anti-analysis. Matches `EP -> PSM_0 (runtime) -> decrypt -> OEP`.

### API redirection — the detail that matters for our IAT work

> "Addresses in the IAT point to obfuscated version of the original API. No
> direct redirection in the code... No destruction of the IAT (all the
> addresses are at their original place). Obfuscated version is created on the
> fly... Sometimes the entire API is rewritten, no final jump to the original
> code... ~20 obfuscation rules (cmc/cmc = nop; push X / xchg [esp],Y = push Y)."

So `sf_iat_rebuild.py` resolves the slots whose pointer is still a real export
(~600 here). The rest ("module+off") point at StarForce's **on-the-fly
obfuscated clones** of the API — same reason there is no clean export match.

**Our sample is heavier than the deck's.** On `SigmaPlus.exe` the redirected
imports are not flat on-the-fly clones you can disassemble in place - each stub
(`call 0x6c12b310; call $+5; pop esi; add esi,K`) routes into a StarForce **VM**
inside `cyvywuwi.dll`'s `.core`, and every stub lands on the same VM entry. So
canonical-trace matching cannot run statically on the stub; the real name must
be observed by tracing through the VM (dynamic HBP, Astroboon's "hook the
redirection"), or by emulating the dispatcher. `sf_iat_deobf.py` names the 644
non-virtualized imports and tags the ~1839 VM ones for that later pass.

Astroboon's method to name a flat clone (applies once you reach the clone body):
1. Disassemble the clone; stop at `RET`; follow unconditional `JMP`, not
   `JCC`; do not enter `CALL`s → an execution trace.
2. Deobfuscate the trace with the ~20 rules → a **canonical form**.
3. Match that canonical form against the canonical forms of real API entries.
4. Disambiguate multiple matches using **adjacent slots** (adjacent IAT
   entries resolve to the same DLL).

### OEP finding (their approach vs ours)

Strip execute rights from the first sections, hook `VirtualProtect` to keep
them stripped, and use a Vectored Exception Handler; when the process tries to
execute an original section you are at the OEP. Dump with Scylla/ImpRec.
(We instead snapshot externally after the bulk section-decrypt and read the
EP thunk: it targets `cyvywuwi.dll!PSM_0`.)

### Anti-analysis catalogue (and why our dumper sidesteps it)

- **Watchdog thread** detects debuggers and patches → kill/suspend it.
- **`ThreadHideFromDebugger`** via `NtSetInformationThread` → hook & block.
- **VM detection**: under VirtualBox, clear
  `HKLM\HARDWARE\DESCRIPTION\System\VideoBiosVersion`.
- **Integrity CRC** over the runtime catches inline patches (why our Frida
  `Interceptor` run aborted with "module modified").

Our `sf_rpm_dump.py` uses no injection, no hooks, no debugger — pure external
`ReadProcessMemory` — so the CRC, the watchdog, and `ThreadHideFromDebugger`
never matter. That is the main divergence from Astroboon's injected-DLL design
and the reason the dump step is anti-tamper-proof here.

### To go further (their closing list)

Armadillo (nanomite, CopyMEM2), SecuROM (triggers), ASProtect (now owned by
StarForce — IAT destruction, custom VM, custom anti-dump), Themida, VMProtect.

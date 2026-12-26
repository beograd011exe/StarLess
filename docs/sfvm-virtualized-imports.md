# StarForce VM-virtualized imports (the 1839) — research state

`sf_iat_deobf.py` names the 644 imports whose thunk resolves to a real export
(directly or via one program-thunk hop). The remaining ~1839 are **virtualized**
and this is what is left to crack.

## What they are

Each virtualized slot points at a per-import stub inside `cyvywuwi.dll`'s
`.core`:

```
call 0x6c12b310          ; single shared StarForce VM dispatcher
call $+5 ; pop esi ; add esi, K     ; position-independent setup
```

Established by `scripts/clone_body_probe.py`:

- All stubs route into the **same** VM entry (`.core` base region); `stub+10+K`
  is not a per-API body - it is uniform VM bootstrap code.
- Emulating a stub for ~900 instructions returns cleanly **without** calling or
  jumping to any real API (`scripts/sfvm_spike.py`). Matches Synacktiv's note:
  the clone is a full rewrite with "no final jump to the original code."

So the real API identity lives in VM state/bytecode, recoverable only by
running the VM resolver with correct process state, then observing the resolved
address (register/memory/slot-patch) - Astroboon's "hook the redirection."

## Why a plain emulator run wasn't enough (blockers hit)

The VM resolver walks `fs:[0x30] -> PEB -> Ldr` to find modules, so it needs a
valid 32-bit segment/TEB/PEB. Three infra blockers, each real, each solvable:

1. **Unicorn 2.1.4** - `reg_write(FS_BASE)` is a documented no-op in 32-bit
   mode; the resolver read `fs:[..]=0` and spun to the instruction cap
   (`scripts/sfvm_spike2.py`).
2. **Dumpulator** - would supply TEB/PEB/GDT automatically, but our minidump,
   taken of a 32-bit (WOW64) process from 64-bit Python, carries the **x64**
   thread context, so Dumpulator set up a 64-bit TEB and faulted
   (`0x77d2...` address). Needs a true 32-bit dump.
3. **Unicorn 2.0.1** (pinned by dumpulator) - manual GDT works but segment-reg
   loads (`SS`/`GS`) throw `UC_ERR_EXCEPTION` on this build
   (`scripts/sfvm_spike3.py`).

## Two concrete completion paths

**A. Proper 32-bit dump -> Dumpulator (recommended).** Produce a WOW64-correct
minidump (x32dbg / 32-bit procdump `-ma`, or `MiniDumpWriteDump` called from a
32-bit host so the CONTEXT is 32-bit). Dumpulator then restores full state; call
each stub with `dp.call(stub, [args])` and detect the resolved export by:
hooking memory writes for values in the export set, watching for the slot being
patched, or logging the first real-DLL API the clone invokes.

**B. Pinned Unicorn + GDT, on-demand RPM paging (no dump).** Harness in
`scripts/sfvm_spike3.py`. Progress achieved:

- FS base in 32-bit mode is set via a **GDT** (one FS descriptor + load the FS
  selector only; reloading SS/GS throws on this Unicorn build).
- The real **32-bit TEB** is located from the main thread
  (`NtQueryInformationThread` -> TEB64, then the offset whose `[+0x30]` equals
  the 32-bit PEB from `NtQueryInformationProcess(ProcessWow64Information)`),
  and paged in from the live process so every TEB field is correct.

With that, the VM resolver runs thousands of instructions (vs spinning before)
but still faults into a bad computed pointer after ~2k instrs: the dispatcher
needs more real state than FS/TEB/PEB alone (handle table, stack fields in the
TEB, and likely a valid call context/args for the specific import). Closing
those piecemeal is open-ended - which is the argument for path A: a full dump
restores **all** of that state at once.

## Picking the real API from a run

The dispatcher may call setup APIs (e.g. `VirtualProtect`) before resolving, so
"first real export touched" is not reliable. Collect every export address the
run writes/holds and take the one the stub **patches into its slot** or
tail-transfers to; disambiguate with adjacent slots (adjacent IAT entries tend
to resolve to the same DLL), per Synacktiv.

## Path A result (Dumpulator on a true 32-bit dump)

A WOW64-correct dump is produced by calling `MiniDumpWriteDump` from **32-bit**
PowerShell (`scripts/make_dump32.ps1`, `SysWOW64`), so the thread CONTEXT is
x86 and Dumpulator accepts it (the 64-bit-sourced dump carried the x64 context
and was rejected). The harness (`scripts/dumpulator_spike.py`) then:

- loads the dump (full TEB/PEB/GDT/modules restored automatically),
- `dp.call(stub, [...])` into a virtualized-import stub,
- applies **anti-anti-debug stubs** (the reusable idea from VMPSlayer): clean
  returns for `NtQueryInformationProcess` (`ProcessDebugPort/DebugFlags/
  DebugObjectHandle`) and a no-op `NtSetInformationThread(ThreadHideFromDebugger)`,
- watches for a resolved export, a tail-call, or a `GetProcAddress /
  LdrGetProcedureAddress` name request.

Findings:

- Without the stubs, a stub burns ~267k instructions looping purely in
  `ZwSetInformationThread` / `ZwQueryInformationProcess` (StarForce's own
  anti-debug) and returns 0.
- With the stubs the anti-debug loops vanish, but the stub still returns
  **without any `GetProcAddress` or tail-call to the real API** - the VM
  *interprets* the cloned API internally. So call-observation alone does **not**
  reveal the import name.
- Driving many stubs surfaces a Dumpulator exception-dispatch assertion when a
  VM path faults under the synthetic (null-arg) call context.

**Conclusion.** Observation-based naming is insufficient for this build; the
real API identity is encoded in the VM's interpreted handlers. Naming the 1839
therefore needs **StarForce VM lifting/devirtualization** - reconstruct what
each cloned handler computes and map it to API semantics (behavioural or
structural fingerprint), not just running it. VMPSlayer's anti-anti-debug layer
transfers (and is applied above); its VMProtect handler-lifter does not -
StarForce needs its own VM lifter. This is the open research frontier.

## Status

644/2530 named and applied in Ghidra. 1839 tagged `SFVM_k<K>` and fully
characterized. Both emulation routes were built and run:

- **Path B** (raw Unicorn + GDT + real 32-bit TEB): runs the VM thousands of
  instructions; faults for want of ever-more process state.
- **Path A** (32-bit dump via `scripts/make_dump32.ps1` -> Dumpulator, with
  VMPSlayer-style anti-anti-debug stubs): the complete, correct route - it runs
  the VM to completion, but the stub resolves the API *internally* with no
  observable `GetProcAddress`/tail-call.

So the remaining work is not more emulation plumbing but a **StarForce VM
lifter** (devirtualize the cloned handlers). That is a separate research
project; the harness here (`scripts/`, gitignored) is its foundation.

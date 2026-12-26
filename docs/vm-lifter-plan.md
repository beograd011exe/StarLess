# Plan: StarForce VM lifter (naming the 1839 virtualized imports)

Goal: recover the real Win32 import behind each `SFVM_k<K>` thunk, which routes
through StarForce's VM dispatcher (`call <disp>; call $+5; pop esi; add esi,K`)
in `cyvywuwi.dll`'s `.core`. We proved (see `sfvm-virtualized-imports.md`) that
the VM *interprets* each cloned API internally - no `GetProcAddress`, no
tail-call - so the name must be reconstructed, not observed.

Everything runs on the existing stealth foundation: a 32-bit minidump
(`make_dump32.ps1`) driven by Dumpulator with VMPSlayer-style anti-anti-debug
stubs. No live debugger, no anti-tamper exposure.

## Phase 0 - harden the harness (0.5-1 day)

- One deterministic per-stub runner: reset VM/CPU state per call, supply a
  valid call frame (return sentinel + N dummy args), cap instructions, and
  **catch faults** (the Dumpulator exception-dispatch assertion) so a bad stub
  is skipped, not fatal.
- Full-fidelity tracer: Unicorn code+mem hooks logging (eip, mnemonic, reads,
  writes, reg deltas) to a compact trace per stub.
- Deliverable: `sf_vm_run.py` - give it a slot, get a clean trace + final state.

## Phase 1 - reverse the VM (the core work, 3-7 days)

- In Ghidra, anchor on the dispatcher (`<disp>`) and the `.core` VM entry; find
  the fetch-decode-execute loop, the **virtual PC**, the **VM context** struct
  (virtual regs / stack), and how a handler is selected (jump table vs computed
  `jmp`).
- From one stub's trace, segment the instruction stream into repeating units =
  handlers; list the distinct handler addresses reached.
- **Cheap high-reward first check (do before the full lift):** scan the VM
  context / registers / `.core` scratch during and after a run for any value
  that is a real module export address, and watch whether the VM writes a
  resolved pointer it then `call`s indirectly. Many protectors keep the real
  address in VM state even when they don't `jmp` to it. If found -> read it,
  map to export, and the whole lift is unnecessary for those imports.
- Deliverable: VM architecture notes + a handler inventory.

## Phase 2 - handler semantics -> micro-ops (2-4 days)

- For each handler, determine its effect as one IR micro-op (`add`, `load`,
  `store`, `push`, `call-real`, `ret`, flag ops, etc.), trace-assisted and
  confirmed by single-handler emulation.
- Deliverable: `handlers.py` - opcode/address -> IR op table.

## Phase 3 - per-stub bytecode -> IR (1-2 days)

- Locate each stub's bytecode (addressed via `K` / stub address) and decode it
  through the handler table into a micro-op sequence; build an IR
  (expression trees / small SSA).
- Apply simplification: constant-fold, dead-code elimination, and the ~20 known
  StarForce peephole identities (`cmc/cmc=nop`, `push X / xchg [esp],Y = push Y`)
  -> a canonical IR per stub.
- Deliverable: `lift.py` - slot -> canonical IR.

## Phase 4 - identify the API (2-4 days)

Two matchers, strongest first:

1. **Structural / canonical match (Astroboon).** Canonicalize real API bodies
   from clean system DLLs the same way (disassemble -> IR -> simplify -> hash)
   into a DB; match each stub's canonical IR -> API name. Disambiguate ties
   with the **adjacent-slot** heuristic (neighbouring IAT entries resolve to the
   same DLL).
2. **Concolic fallback** (Triton/angr) for the still-ambiguous: drive the
   lifted stub and the candidate API on the same symbolic inputs and compare
   output/memory-effect constraints.

- Deliverable: `match.py` - canonical IR -> `DLL!Func`, with a confidence.

## Phase 5 - integrate (0.5 day)

- Emit resolved names into `work/iat_map.txt`, regenerate the Ghidra label
  script, re-verify with `ghidra/sf_verify.java`, report coverage gain over the
  644 baseline.

## Tooling

Dumpulator (execute/trace), Ghidra (VM RE + final labels), capstone (decode),
Triton or angr (symbolic lift + canonicalization), the existing `tools/` +
`scripts/` harness.

## Risk / honesty

- Phase 1 dominates; handler count and whether the VM is a shared interpreter
  vs per-API threaded code decide the effort.
- If clones are *full* API rewrites, matching must cover the whole body, not a
  prologue - more brittle; the concolic fallback matters.
- Realistic estimate: ~2-3 focused weeks for solid coverage. The Phase-1 cheap
  check could short-circuit a large fraction in days if the VM retains resolved
  pointers.
- Partial results are useful at every phase (VM notes, handler table, any
  subset named), so ship incrementally.

## Suggested execution

Its own focused session/branch. Start with Phase 0 + the Phase-1 cheap check;
decide whether the full lift is needed based on what that check finds.

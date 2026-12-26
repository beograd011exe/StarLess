# frida/ — why inline hooking fails on StarForce 5.9x

`sf_dump.py` + `sf_dump_agent.js` are kept as a **negative result**: they hook
the ProtectSDK init functions with Frida's `Interceptor` and dump sections
when `PSC_StartInitialization` returns.

They do **not** work against StarForce. `Interceptor.attach` writes a trampoline
over each hooked function's prologue; StarForce runs a code-integrity CRC over
the runtime DLL early in `PSM_0` and aborts:

> The application module ... has been modified. It may be damaged or infected
> by a virus.

Any technique that modifies code in the target process (Frida `Interceptor`
or `Stalker`, software breakpoints, patched prologues) trips this check. So
will most ptrace/debugger attaches, via separate anti-debug checks.

## Use the stealth dumper instead

`../tools/sf_rpm_dump.py` reads the target from a **separate process** with
`ReadProcessMemory` only — no injection, no code writes, not a debugger — so
the CRC and anti-debug checks never fire. StarForce decrypts all code in bulk
during init, so one external snapshot captures the plaintext image. See
[../docs/sigmaplus-case-study.md](../docs/sigmaplus-case-study.md).

Keeping this folder documents the dead end so the next person does not repeat
it.

# Reconstruction notes — CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13

## Approach
- Imported the stripped x86-64 ELF into Ghidra (MCP), ran auto-analysis, and
  decompiled every non-thunk (application-defined) function.
- Recovered program structure from the decompiled C and the well-known Juliet
  `std_testcase.h` / `io.c` support library, then wrote an independent,
  coherent C implementation (not a copy of Ghidra output).

## Program summary
- **Bad-only build.** `entry` passes `FUN_001012c1` to `__libc_start_main`;
  that function (reconstructed as `main`) seeds `srand(time(NULL))`, prints
  `"Calling bad()..."`, calls the vulnerable function, then prints
  `"Finished bad()"`. No `good`/`goodG2B`/`goodB2G` functions exist in the
  binary.
- **Vulnerable function** (`FUN_001011e9`, reconstructed as `bad`):
  - allocates a 100-element `wchar_t` buffer with `alloca`;
  - fills it with `L'A'` (99 elems) + NUL terminator;
  - moves the destination pointer **8 elements before** the buffer start
    (`data = dataBuffer - 8`) — this is the CWE-124 flaw;
  - fills a 100-element `wchar_t` source with `L'C'` + NUL;
  - `memcpy(data, source, 100*sizeof(wchar_t))` → underwrite of 32 bytes
    before the allocated region;
  - NUL-terminates and `printWLine`s the result.

## Assumptions / inferred behavior
- Names (`bad`, `printWLine`, `decodeHexChars`, `globalReturnsTrue`, …) are
  inferred from behavior and the standard Juliet harness; the binary is
  stripped.
- `wchar_t` is 4 bytes (Linux/gcc), consistent with `memcpy` size 400 = 100×4
  and the decompiler's wide-string handling.
- Flow variant `_13` uses `if (GLOBAL_CONST_FIVE == 5)` around the sink. This
  always-true, compile-time-constant guard was folded away by the optimizer
  (the decompilation shows no branch). It is reproduced as an always-true
  guard purely for structural fidelity; it does not change behavior.
- `FUN_00101416` prints a `long long` but the binary uses `%ld`
  (printLongLongLine); reproduced as observed.

## Uncertainties
- The 18 trailing 7-byte functions (`FUN_001017ab` … `FUN_00101822`) all
  decompile to empty `return;` bodies. They are almost certainly linker/CRT
  padding or stub artifacts rather than source-level functions; they are
  recorded and decompiled but intentionally omitted from the reconstruction.
- Exact faulting instruction was not pinned down; both binaries crash with
  SIGSEGV before any stdout flush (stdout is block-buffered off a TTY).

## Omitted functionality
- CRT/startup glue (`_DT_INIT`, `_DT_FINI`, `_INIT_0`, `_FINI_0`,
  `FUN_00101020`, `FUN_00101130`, `FUN_00101160`, `entry`) is provided by the
  C runtime/linker and is not reproduced in source; `main` stands in for the
  `__libc_start_main` target.
- The std_testcase helpers unreachable on the bad path (print*, decodeHex*,
  globalReturns*) are included for fidelity but are not called.

## Differences from Ghidra decompilation
- Ghidra renders the underwrite as `local_10 = local_18 + -8;` with raw
  pointer arithmetic and `undefined` types; the reconstruction expresses the
  same operation with `wchar_t *` and named locals.
- Ghidra's `__ctype_b_loc()[c] & 0x1000` idiom is expressed as the equivalent
  `isxdigit()` in `decodeHexChars` (the underlying glibc implementation).

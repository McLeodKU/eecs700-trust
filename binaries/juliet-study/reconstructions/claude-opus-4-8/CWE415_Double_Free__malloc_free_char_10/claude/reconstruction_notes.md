# Reconstruction Notes — CWE415_Double_Free__malloc_free_char_10

## Approach
- Imported the ELF into Ghidra 7.0.0 (headless), ran auto-analysis, and
  enumerated functions.
- Classified the 98 total functions into: library PLT thunks (excluded),
  CRT/runtime glue (excluded), and 40 application-defined functions
  (0x001011f9–0x001017b8), which were all decompiled and reconstructed.
- Reconstruction is derived from Ghidra's decompilation and the binary's
  observable behavior, rewritten as coherent, idiomatic C rather than copied.

## Program summary
Bad-only Juliet build. `main()` (FUN_00101257) seeds `srand(time(NULL))`,
prints "Calling bad()...", calls `bad()`, then would print "Finished bad()".
`bad()` (FUN_001011f9) performs the CWE-415 double free.

## The vulnerability (preserved)
`bad()` tests the same always-true global (`DAT_00104078`, reconstructed as
`globalTrue == 1`) in two separate `if` blocks:
1. First block: `malloc(100)`, NULL-check (`exit(-1)` on failure), then `free`.
2. Second block: `free` the same pointer again → **double free (CWE-415)**.
This matches the Juliet `_10` flow-variant (two independent `globalTrue`
guards). The bug is intentionally left intact.

## Function identity mapping (inferred)
- FUN_001011f9 → `bad()`
- FUN_00101257 → `main()`
- FUN_001012a6..FUN_001014de → io.c print helpers (printLine, printWLine,
  printIntLine, printShortLine, printFloatLine, printLongLine,
  printLongLongLine, printSizeTLine, printHexCharLine, printWcharLine,
  printUnsignedLine, printHexUnsignedCharLine, printDoubleLine, printIntIntLine)
  identified by format strings.
- FUN_00101510 → `printBytesLine`
- FUN_00101572 → `decodeHexChars` (narrow); FUN_00101652 → `decodeHexWChars`
- FUN_0010170d/718/723 → `globalReturnsTrue` / `globalReturnsFalse` /
  `globalReturnsTrueOrFalse`

## Assumptions / inferred behavior
- `DAT_00104078` is a non-zero initialized global; both guards use it, so both
  branches execute. Reconstructed as `int globalTrue = 1;`.
- `printLongLine` and `printLongLongLine` both emit `"%ld\n"` in the binary;
  reconstructed with distinct signatures but matching output.
- `decodeHexChars`/`decodeHexWChars` format-string pointers (DAT_0010206c /
  DAT_00102074) were not dumped; inferred as `"%2hhx"` / `L"%2hhx"` from the
  one-byte store (`local_14[0]`) and hex-digit gating. Exact width specifier is
  an assumption; these functions are unreachable in this build so untested.

## Uncertainties
- **18 empty functions** (FUN_00101741–FUN_001017b8), each 7 bytes decompiling
  to a bare `return;`. Their precise source identities are unknown (they carry
  no strings, args, or callers in the analysis). Reconstructed as uniquely
  named no-op stubs to keep the inventory complete; their (no-op) behavior is
  preserved but their original names/intent are UNCERTAIN.
- `printWcharLine` (FUN_0010142a) builds a 2-element wide buffer on the stack
  and prints with `%ls`; reconstructed accordingly.

## Omitted functionality
- Library PLT thunks (malloc, free, printf, puts, time, srand, rand, exit,
  iswxdigit, __ctype_b_loc, __isoc99_sscanf/swscanf, wprintf, __cxa_finalize)
  — not application code.
- CRT glue: _DT_INIT, entry/_start, deregister/register_tm_clones,
  __do_global_dtors_aux, frame_dummy, _fini, and the indirect stub
  FUN_00101020 — provided by the toolchain, not reconstructed.
- No good()/goodG2B()/goodB2G() present (bad-only build).

## Significant differences from Ghidra output
- Ghidra `undefined8`/`undefined4`/raw pointer arithmetic replaced with proper
  C types and library calls.
- `__ctype_b_loc()[...] & 0x1000` rendered as `isxdigit(...)`.
- Control flow and the double-free semantics are unchanged.

## Completeness
All 40 application-defined functions were decompiled and reconstructed. The
reconstruction is behaviorally complete for the single reachable execution
path; the 18 empty-stub identities remain uncertain as noted above.

# Reconstruction Notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09

## Approach
- Imported the stripped x86-64 PIE ELF into Ghidra (MCP), ran auto-analysis,
  enumerated functions, and decompiled every application-defined function.
- Binary is **stripped**; all names are Ghidra-assigned `FUN_xxxxxxxx`. Roles were
  inferred purely from decompiled behavior and the standard Juliet
  `std_testcase_io` helper set — no external source or online lookup was used.
- The reconstruction re-expresses the program as idiomatic C that preserves
  control flow, data flow, and the intended vulnerability.

## Program identity (inferred)
- Juliet-style **bad-only** build. `main()` (FUN_00101292) seeds `srand(time(NULL))`,
  prints "Calling bad()...", calls `bad()`, prints "Finished bad()". No
  `good`/`goodG2B`/`goodB2G` functions exist in the binary.

## Vulnerability (preserved, not fixed)
- `bad()` (FUN_001011f9): `malloc(10)` allocates **10 bytes**, but the buffer is
  used as `int[10]` and a loop writes 10 int elements (**40 bytes**) copied from a
  40-byte zero-initialized stack array.
- This is **CWE-131** (incorrect buffer-size calculation: missing `* sizeof(int)`)
  producing a **CWE-122** heap-based buffer overflow. Preserved exactly.
- The `_09` variant's `if(GLOBAL_CONST_TRUE)` guard was constant-folded away by the
  optimizer; only the vulnerable branch survives in the binary.

## Assumptions / inferred behavior
- The 20 small helpers map 1:1 to Juliet `std_testcase_io` functions
  (`printLine`, `printWLine`, `printIntLine`, `printShortLine`, `printFloatLine`,
  `printLongLine`, `printLongLongLine`, `printSizeTLine`, `printHexCharLine`,
  `printWcharLine`, `printUnsignedLine`, `printHexUnsignedCharLine`,
  `printDoubleLine`, `printStructLine`, `printBytesLine`, `decodeHexChars`,
  `decodeHexWChars`, `globalReturnsTrue`, `globalReturnsFalse`,
  `globalReturnsTrueOrFalse`). These are compiled in but unreferenced by the
  bad-only path; retained to represent the binary's function set.
- `printLongLongLine` (FUN_001013e7) decompiles identically to `printLongLine`
  (`"%ld"` with a 64-bit argument) — expected on LP64 where `long`==`long long`
  width in codegen.
- `decodeHexChars`/`decodeHexWChars` use the glibc `__ctype_b_loc()` `_ISxdigit`
  bit (`0x1000`) and `sscanf`/`swscanf` with a `%2x`-style format (format strings
  `DAT_0010206c` / `DAT_00102074`, not fully dumped but consistent with `%2x`).

## Uncertainties
- Exact format-string bytes at `DAT_0010206c` and `DAT_00102074` were not dumped;
  `%2x` is inferred from the surrounding hex-pair decode logic. Does not affect the
  reachable (bad) path.
- `printWcharLine` (FUN_00101465) builds a 2-element wchar buffer and prints with
  `%ls`; reconstructed faithfully.

## Omitted / not reconstructed
- CRT/runtime glue (`_start`/entry, `_DT_INIT`, `_DT_FINI`, `register_tm_clones`,
  `deregister_tm_clones`, `frame_dummy`, `__do_global_dtors_aux`, PLT stub
  `FUN_00101020`) is compiler/linker-generated and intentionally not reconstructed;
  the C runtime provides equivalents.
- 18 identical 7-byte `return;` stubs in 0x0010177c–0x001017f3 are trailing-padding
  artifacts disassembled as functions by Ghidra; not real source, not reconstructed.

## Differences from Ghidra output
- Reconstruction uses proper C types (`int *`, `size_t`, `wchar_t`) and the named
  `source[10]`/`data` locals instead of Ghidra's `undefined`/`local_xx` forms.
- `main` returns `int` and takes `(argc, argv)` (Ghidra showed `void`).
- Behavior is preserved; see `validation/behavioral_tests.txt` (identical output).

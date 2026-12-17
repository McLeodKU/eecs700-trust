# Reconstruction Notes — CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13

## Approach
- Imported the stripped x86-64 PIE ELF into Ghidra (MCP), ran auto-analysis.
- Enumerated all 47 application-defined (non-thunk, non-external) functions and
  decompiled every one with the Ghidra decompiler.
- Classified functions into: the vulnerable test case (`bad`, `main`), the
  Juliet `io.c` helper library, and C-runtime scaffolding.
- Reconstructed a single coherent C translation unit, cross-checking the
  vulnerable function against the raw disassembly (alloca sizing + copy loop).

## Identified functions (inferred Juliet names)
- `FUN_001011d9` = `bad()` — the vulnerable function.
- `FUN_001012cf` = `main()` — seeds rand, prints banners, calls `bad()`.
- `FUN_0010131e`..`FUN_00101588` = `io.c` print helpers (`printLine`,
  `printWLine`, `printIntLine`, `printShortLine`, `printFloatLine`,
  `printLongLine`, `printLongLongLine`, `printSizeTLine`, `printHexCharLine`,
  `printWcharLine`, `printUnsignedLine`, `printHexByteLine`, `printDoubleLine`,
  `printStructLine`, bytes-hex printer).
- `FUN_001015ea` = `decodeHexChars`, `FUN_001016ca` = `decodeHexWChars`.
- `FUN_00101785/90/9b` = `globalReturnsTrue/False/TrueOrFalse`.

## The vulnerability (preserved)
From the disassembly of `bad()`:
- Two `alloca` allocations whose size arguments differ by exactly one byte:
  `dataBadBuffer = ALLOCA(10)` and `dataGoodBuffer = ALLOCA(10+1)`.
- A 4-byte global (`0x00102090`, value 5) is compared with `5`; when equal the
  bad branch selects `dataBadBuffer` and clears its first byte. Modeled as
  `static int staticFive = 5;`.
- `source` = `"AAAAAAAAAA"` (10 'A' + NUL = 11 bytes). The copy loop runs
  `i = 0 .. strlen(source)` inclusive = 11 iterations, writing 11 bytes into the
  10-byte `dataBadBuffer` — a one-byte stack buffer overflow (CWE-121/CWE-193).
- This off-by-one is intentionally retained; no fix was applied.

## Assumptions / inferences
- The `_13` flow variant uses a statically-initialized int compared with 5 for
  dead-code elimination. The decompiler constant-folded the guard (always true);
  the disassembly confirms the compare and the two branches.
- `decodeHexChars`/`decodeHexWChars` format strings (`&DAT_0010206c` /
  `&DAT_00102074`) were read from memory as narrow `"%02x"` and wide `L"%02x"`.
  These functions are linked in but not exercised by `main`.
- `isxdigit` was used to represent the `__ctype_b_loc()[c] & 0x1000` test (the
  `_ISxdigit` bit); behavior is equivalent.

## Uncertainties / omissions
- Eighteen 7-byte functions (`FUN_001017b9`..`FUN_00101830`) have bodies of a
  bare `return;`. Their original names/purpose are not recoverable from the
  stripped binary; reproduced as empty `stub_*` functions with no effect.
- C-runtime scaffolding (`_DT_INIT`, `_DT_FINI`, `entry`/`_start`,
  `register_tm_clones`/`deregister_tm_clones`, `__do_global_dtors_aux`,
  `frame_dummy`, `_FINI_0`) is toolchain-generated; it is documented but not
  re-implemented (the reconstruction relies on the standard C runtime via
  `main`). This does not affect observable program behavior.

## Differences from Ghidra output
- Ghidra folded the `staticFive == 5` guard and showed a single 37-byte stack
  array for the bad buffer; the reconstruction restores the two `alloca` calls
  and the guard from the disassembly.
- Variables/functions are given meaningful names; types are concrete C types
  instead of Ghidra's `undefined*`.
- The reconstruction is a compiling C program, not a literal copy of decompiler
  text.

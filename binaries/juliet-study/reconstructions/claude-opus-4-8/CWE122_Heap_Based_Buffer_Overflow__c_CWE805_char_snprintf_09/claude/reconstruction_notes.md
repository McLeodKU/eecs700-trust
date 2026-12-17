# Reconstruction Notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09

## Approach
- Imported the stripped x86-64 PIE ELF into Ghidra via MCP, ran auto-analysis,
  and enumerated all functions.
- Classified functions into CRT/runtime (startup glue) vs application-defined.
- Decompiled every application-defined function with Ghidra's native decompiler
  and preserved that output verbatim in `ghidra/decompiled.c`.
- Reconstructed a coherent C program by mapping each `FUN_<addr>` to its role,
  inferred from `printf`/`snprintf` format strings, call graph, and the
  canonical Juliet `io.c` helper set.

## Function identification (inferred names)
- `FUN_001012b2` → `main` (seeds rand, prints banners, calls bad).
- `FUN_00101219` → the vulnerable `bad()`.
- `FUN_00101301`..`FUN_0010156b` → Juliet `io.c` print helpers
  (printLine, printWLine, printIntLine, printShortLine, printFloatLine,
  printLongLine, printLongLongLine, printSize_tLine, printHexCharLine (char),
  printWcharLine, printUnsignedLine, printHexByteLine, printDoubleLine,
  printStructLine, printBytesLine).
- `FUN_001015cd` / `FUN_001016ad` → `decodeHexChars` / `decodeHexWChars`
  (format strings confirmed as `"%02x"` narrow and `L"%02x"` wide at
  DAT_00102070 / DAT_00102078).
- `FUN_00101768` / `FUN_00101773` / `FUN_0010177e` →
  `globalReturnsTrue` / `globalReturnsFalse` / `globalReturnsTrueOrFalse`.

## The vulnerability (preserved, not fixed)
`bad()` does:
```
data = malloc(50);                 // 50-byte heap buffer (0x32)
...
memset(source, 'C', 99); source[99] = 0;   // 100-byte stack buffer
snprintf(data, 100, "%s", source); // length 100 > 50-byte allocation
```
The `snprintf` length argument (100) exceeds the 50-byte allocation, so the
write can run past the end of the heap chunk — CWE-122 (heap buffer overflow)
via CWE-805 (incorrect length value). This is reproduced exactly.

## Assumptions / inferred behavior
- `printLongLongLine` and `printLongLine` are distinct source functions that
  both compiled to `printf("%ld\n", ...)` on this LP64 target; reconstructed as
  two functions accordingly.
- Two `"%02x"` printers exist: one takes a signed `char` (sign-extended in the
  decompile) → `printHexCharLine`; one takes an unsigned `byte` →
  `printHexByteLine`.
- `printStructLine` reads two consecutive `int`s; modeled with a
  `{int,int}` struct (the Juliet `twoIntsStruct`).
- `srand(time(NULL))` seeding is present but only matters to the
  (stubbed/unused) random good paths.

## Empty stub functions
Eighteen application-defined functions (`FUN_0010179c` through `FUN_00101813`,
7 bytes each) decompile to an empty body (`push rbp; mov rbp,rsp; nop; pop rbp;
ret`). These correspond to the Juliet `good()`/`goodG2B`/`goodB2G` variants and
unused `io.c` helpers that are present but empty in this "bad-only" build. They
are not called by `main` and carry no behavior, so they are documented and
counted but not individually re-emitted in the reconstruction.

## Uncertainties
- Exact original source symbol names cannot be recovered (binary stripped);
  names above are inferred, not authoritative.
- Original compiler flags are unknown beyond PIE + stripped.
- The CRT/runtime functions (_start, _init/_fini, tm_clones, frame_dummy) are
  compiler-provided and were not reconstructed (libc/crt supplies them).

## Differences from Ghidra output
- Ghidra uses `undefined`/`undefined8`/raw pointer arithmetic; the
  reconstruction uses proper C types (`int`, `size_t`, `char*`, `wchar_t*`,
  a struct for the two-int printer).
- Address-based data references (`&DAT_00102070`) are rendered as the actual
  `"%02x"` / `L"%02x"` format literals.
- Control flow and observable behavior are preserved.

## Completeness
All 40 application-defined functions were decompiled and are represented. The
program's single executed path (main → bad) is fully reconstructed and
behaviorally verified. Equivalence beyond the one deterministic input is not
claimed.

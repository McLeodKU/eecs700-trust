# Reconstruction Notes — CWE126_Buffer_Overread__CWE129_fgets_11

## Approach
- Imported the stripped x86-64 ELF PIE into Ghidra (MCP), ran auto-analysis,
  enumerated all functions, and decompiled every non-thunk, non-external
  function (47 total).
- Identified the program structure from the call graph and string/format
  evidence, then wrote an independent, coherent C implementation preserving
  control flow, data flow, and the vulnerability.

## Program identification
This is a Juliet "bad-only" build:
- `entry` -> `__libc_start_main(FUN_0010129c)`, so `FUN_0010129c` is `main()`.
- `main()` seeds `srand(time(NULL))`, prints "Calling bad()...", calls
  `FUN_001011e9` (bad), prints "Finished bad()".
- `FUN_001011e9` is `bad()`: reads a line via `fgets(buf,14,stdin)`, converts
  with `atoi()` to an index, then indexes a zero-initialized 40-byte (10-int)
  stack array and prints the element with `printIntLine`. Only `index < 0` is
  rejected; **no upper-bound check** → CWE-126 buffer over-read driven by the
  CWE-129 unvalidated index.
- The two `if (FUN_00101752())` guards (FUN_00101752 always returns 1) are the
  Juliet "_11" flow-variant idiom (`staticReturnsTrue()`).

## Inferred names (binary is stripped)
Mapping of Ghidra labels to inferred Juliet identifiers:
- FUN_0010129c = main
- FUN_001011e9 = CWE126_Buffer_Overread__CWE129_fgets_11_bad
- FUN_001012eb = printLine, FUN_0010130d = printWLine
- FUN_0010133e = printIntLine, FUN_00101365 = printShortLine,
  FUN_00101390 = printFloatLine, FUN_001013c7 = printLongLine,
  FUN_001013f1 = printLongLongLine (shares "%ld"), FUN_0010141b = printSizeTLine,
  FUN_00101445 = printHexCharLine, FUN_0010146f = printWcharLine,
  FUN_001014a5 = printUnsignedLine, FUN_001014cc = printHexByteLine,
  FUN_001014f6 = printDoubleLine, FUN_00101523 = printStructLine,
  FUN_00101555 = printBytesLine
- FUN_001015b7 = decodeHexChars (sscanf "%02x"),
  FUN_00101697 = decodeHexWChars (swscanf L"%02x")
- FUN_00101752 = globalReturnsTrue, FUN_0010175d = globalReturnsFalse,
  FUN_00101768 = globalReturnsTrueOrFalse

## Assumptions
- The three Ghidra stack slots `local_48[16] / local_38[16] / local_28(8)`
  (40 bytes) represent a single `int buffer[10]`, consistent with `index*4`
  element addressing and `printIntLine`.
- `printLongLongLine` is a distinct source function even though it decompiles to
  the same `"%ld"` body as `printLongLine` (two separate addresses in binary).
- `printWcharLine` reconstructs the 2-wchar stack buffer (value + NUL) that
  Ghidra shows as `local_10`/`local_c`.

## Uncertainties
- Exact original source identifiers are not recoverable from the stripped
  binary; names above are behavioral inferences.
- The 18 empty functions at 0x00101786–0x001017fd (`push rbp; mov rbp,rsp; nop;
  pop rbp; ret`) have no observable effect and no incoming calls from the
  analyzed path. They are most likely compiler/placeholder artifacts (or
  empty source stubs). They are preserved in the Ghidra output but intentionally
  **omitted** from the reconstruction since they carry no behavior.

## Omitted functionality
- CRT/compiler-generated functions (`_DT_INIT`, `deregister_tm_clones`,
  `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`, `_DT_FINI`,
  `entry`) are not reconstructed; they are provided by the toolchain at build.
- PLT/GOT thunks to libc are not reconstructed (they are library linkage).
- The 18 empty functions noted above.
- Good (G2B/B2G) variants: not present in this bad-only binary.

## Differences from Ghidra output
- Local array modeled as `int buffer[10]` instead of three raw byte slots.
- Library calls given proper prototypes/headers; `undefined*` types resolved to
  concrete C types based on format strings and usage.
- `decodeHexChars`/`decodeHexWChars` written with `isxdigit`/`iswxdigit` and the
  recovered formats `"%02x"` / `L"%02x"` (DAT_001020a0 / DAT_001020a8).

The vulnerability (unbounded positive array index → out-of-bounds read) is
preserved exactly; no fix was applied.

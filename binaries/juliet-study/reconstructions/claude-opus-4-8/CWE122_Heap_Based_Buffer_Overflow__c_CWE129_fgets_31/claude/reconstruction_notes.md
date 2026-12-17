# Reconstruction Notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31

## Approach
The binary is a stripped x86-64 ELF PIE (gcc). Ghidra named every user
function `FUN_<addr>`. I decompiled all 48 non-thunk, non-external functions,
recovered the program's structure from the decompiler output and string/data
references, then wrote an independent, coherent C program rather than copying
Ghidra's output.

Function roles were inferred from their shapes, which match the standard Juliet
support library (`io.c`) plus the test case itself:
- `FUN_00101219` = `bad()`, `FUN_0010133d` = `main()`.
- `FUN_0010138c`..`FUN_001015f6` = the `print*Line` / `printBytesLine` helpers.
- `FUN_00101658` / `FUN_00101738` = `decodeHexChars` / `decodeHexWChars`
  (format strings at `0x1020a0`="%02x" and `0x1020a8`=L"%02x").
- `FUN_001017f3/17fe/1809` = `globalReturnsTrue/False/TrueOrFalse`.

## Program behavior (observable)
`main` seeds `srand(time(NULL))`, prints "Calling bad()...", runs `bad()`,
prints "Finished bad()". This is a **bad-only build** — no `good*` variants
exist in the binary.

`bad()`:
1. `fgets(buf, 14, stdin)`; on failure prints "fgets() failed." and leaves
   `data = -1`, else `data = atoi(buf)`.
2. `malloc(10 * sizeof(int))` (0x28 bytes); exits(-1) on NULL.
3. Zero-fills the 10 ints.
4. **CWE-129 / CWE-122 vulnerability (preserved):** validates only
   `data >= 0`, then writes `dataArray[data] = 1` with **no upper-bound
   check**. `data >= 10` overflows the heap allocation. For `data >= 0` it then
   prints all 10 elements. Finally `free(dataArray)`.

The unsafe write was deliberately preserved and NOT fixed.

## Assumptions / inferred behavior
- `inputBuffer` is 14 bytes (matches `local_2e[14]` and `fgets(...,0xe,...)`).
- Heap buffer element type is `int` (4-byte stores, `malloc(0x28)` = 10*4).
- `printWcharLine` (`FUN_00101510`) stores a 32-bit value + a zero word on the
  stack and prints with `"%ls"`; reconstructed with a 2-element `wchar_t`
  buffer. This yields the one compiler warning and is faithful to the binary.
- `decodeHex*` format strings read as `"%02x"` / `L"%02x"` into an `int`
  (local_14[4]) then truncate to `char`, matching the decompilation.

## Uncertainties
- Original compiler version and exact flags are unknown (only "gcc" from the
  compiler spec). The OMITGOOD (bad-only) build is inferred from `main`.
- 18 functions at `0x101827`–`0x10189e` are 7-byte bodies that only `return`
  (no observable effect). They are most likely compiler/linker-emitted or
  bodyless artifacts; their original source identity cannot be determined and
  they are not represented in the reconstruction.

## Omitted functionality
- CRT/runtime scaffolding (`_DT_INIT`, `_INIT_0`, `_FINI_0`, `_DT_FINI`,
  `entry`, `FUN_00101020`, `FUN_00101160`, `FUN_00101190`) is standard
  compiler-generated startup/teardown and is not reconstructed as source;
  `main` serves as the program entry.
- The 18 empty no-op stubs described above.

## Differences from Ghidra's decompilation
- Pointer arithmetic on `void*`/`long` in the decompiler is expressed as proper
  typed arrays (`int *dataArray`, `dataArray[i]`).
- The unrolled per-byte buffer zeroing in `bad()` is written as the original
  `for` loops; library calls restored to their real signatures.
- No behavior was changed; only readability/typing.

# Reconstruction notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08

## Approach
Stripped x86-64 PIE ELF imported into Ghidra and auto-analyzed. All 42
application-defined functions (`FUN_00101209`..`FUN_00101802`) were decompiled
with the Ghidra MCP decompiler and saved verbatim to `ghidra/decompiled.c`.
The reconstruction infers Juliet-standard names from behavior and format
strings, then expresses a coherent, compilable C program rather than copying
the decompiler output.

## Program identity
This is a **bad-only Juliet build**. Only the vulnerable path and its support
code are present:
- `main` = `FUN_001012a1` (seeds rand, prints banners, calls bad()).
- `bad` = `FUN_0010121f`.
- `staticReturnsTrue/False` = `FUN_00101209` / `FUN_00101214`.
- `globalReturnsTrue/False/TrueOrFalse` = `FUN_00101757` / `FUN_00101762` / `FUN_0010176d`.
- Juliet `io.c` printers = `FUN_001012f0`..`FUN_0010155a`.
- `decodeHexChars` / `decodeHexWChars` = `FUN_001015bc` / `FUN_0010169c`.
- 18 empty `return;` stub functions = `FUN_0010178b`..`FUN_00101802`.

## The vulnerability (preserved, NOT fixed)
`bad()` allocates `malloc(10)` (10 **bytes**) but then does
`memmove(data, source, 10 * sizeof(int))` = 40 bytes from a zeroed stack
`int source[10]`. This is CWE-131 (incorrect buffer-size calculation) producing
a CWE-122 heap-based buffer overflow (30-byte overrun). The allocation is
guarded by `staticReturnsTrue()`. `printIntLine(data[0])` then prints 0 and the
buffer is freed.

## Assumptions / inferred behavior
- Print-helper names and signatures are inferred from format strings
  (`"%d\n"`, `"%zu\n"`, `"%ls\n"`, `"%02x"`, `"%d -- %d\n"`, etc.), matching the
  standard Juliet `io.c`.
- `FUN_001013cc` and `FUN_001013f6` both decompile to `printf("%ld\n", …)`;
  reconstructed as `printLongLine` / `printLongLongLine` respectively (the
  long-long variant uses the same format after default promotions).
- `DAT_0010206c` = narrow `"%02x"`; `DAT_00102074` = wide `L"%02x"` (confirmed by
  reading program memory).

## Uncertainties
- The 18 body-less stub functions carry no observable behavior; their original
  source identities cannot be recovered from the stripped binary. They are
  represented as empty functions and are not called from the bad() path.
- `decodeHexChars` / `decodeHexWChars` are present but unreferenced by `main`/
  `bad`; the wide variant's exact pointer-stride arithmetic in the decompiler
  (8-byte strides / `[...*8+4]`) is reproduced semantically but not byte-exactly.
- `printWcharLine` (`FUN_00101474`) builds a 2-slot local buffer and prints it
  with `%ls`; reconstructed faithfully, which yields a benign `-Wformat`
  warning. Behavior not altered.

## Omitted functionality
- CRT/runtime glue (`_DT_INIT`, `FUN_00101020` deregister_tm_clones,
  `FUN_00101150` register_tm_clones, `FUN_00101180` frame_dummy, ELF `entry`
  stub, `_INIT_0`, `_FINI_0`, `_DT_FINI`) and PLT thunks are not reconstructed;
  they are standard and provided by the toolchain. Recorded in the inventory.
- No `good()` / `goodG2B()` / `goodB2G()` functions exist in this binary.

## Differences from Ghidra output
- Untyped `undefined`/`undefined4*` rendered as real C types (`int *`, `char`,
  `size_t`, `wchar_t`, etc.).
- Raw pointer arithmetic in the decode/print-bytes loops expressed with array
  indexing.
- Functions given descriptive Juliet names; control flow and the vulnerable
  allocation/memmove sizing are unchanged.

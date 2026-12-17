# Reconstruction Notes — CWE416_Use_After_Free__malloc_free_char_06

## Approach
The binary is a stripped x86-64 PIE ELF. It was imported and auto-analyzed in
Ghidra (MCP, v7.0.0); all 47 non-thunk functions were decompiled. The program
is a Juliet test case built **bad-only**: `main` calls only `bad()`, and no
`good`/`goodG2B`/`goodB2G` path is present in the binary.

The reconstruction was produced from the decompiled control/data flow plus
recognition of the standard Juliet `io.c` helper set (printLine, printIntLine,
decodeHexChars, globalReturnsTrue, etc.), whose bodies match one-to-one.
Function names are inferred (originals are stripped); logic is taken from the
decompilation, not assumed.

## The vulnerability (preserved intentionally)
`bad()` (FUN_00101209):
1. `malloc(100)`, exit(-1) on failure.
2. `memset(data, 'A', 99)`, then `data[99] = '\0'`.
3. `free(data)`.
4. `printLine(data)` — **use of the freed pointer (CWE-416)**.

This is reproduced verbatim; gcc even emits `-Wuse-after-free` on the
reconstruction, confirming the flaw is intact.

## Key inferences
- `main` seeds `srand(time(NULL))` (unused by the bad path but part of the
  standard Juliet harness) and wraps `bad()` in two `printLine` status calls.
- Hex-decode helpers: `sscanf(..., "%02x", ...)` / `swscanf(..., L"%02x", ...)`
  format strings were read directly from `.rodata` (0x102070 / 0x102078).
  The hex-digit test `(*__ctype_b_loc())[c] & 0x1000` is glibc's `_ISxdigit`,
  reconstructed as `isxdigit`. The wide variant uses `iswxdigit`.
- `printWcharLine` builds a 2-wchar NUL-terminated stack buffer then
  `printf("%ls\n", ...)`, matching the two stack slots in the decompilation.

## Uncertainties
- The 18 adjacent 7-byte functions at 0x1772–0x17e9 all decompile to an empty
  `return;`. They appear to be compiler/linker-emitted stubs or alignment
  artifacts in the `.text` tail (not reachable application logic). They are
  included in `decompiled.c` and the inventory but omitted from the C
  reconstruction as they carry no behavior.
- Original compiler flags are unknown; `.comment` records GCC 14.2.0 (Debian).
  Decompilation style is consistent with low/no optimization.
- `printLongLongLine` (FUN_001013dd) prints with `%ld` in the binary (identical
  to `printLongLine`), reflecting the original source; reproduced as-is.

## Omitted / not reconstructed
- CRT glue (`_start`/entry, `_DT_INIT`, `_DT_FINI`, `__do_global_dtors_aux`,
  `register_tm_clones`/`deregister_tm_clones`) — standard, compiler-generated.
- The empty 7-byte stub functions (see above).
- The `good()` path — not present in this bad-only build.

## Differences from Ghidra output
- Ghidra `undefined`/`undefinedN` types replaced with concrete C types
  (`char*`, `size_t`, `wchar_t`, a `_twoIntsStruct`), and pointer arithmetic
  rewritten as array indexing for readability. Observable behavior is preserved;
  this is a coherent reimplementation, not a copy of the decompiler text.

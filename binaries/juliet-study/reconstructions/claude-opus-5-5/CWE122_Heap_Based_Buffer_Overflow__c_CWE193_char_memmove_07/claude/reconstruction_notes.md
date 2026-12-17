# Reconstruction notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07

## Approach
Rebuilt from Ghidra decompilation of `FUN_00101219`/`FUN_001012a6`, `.data` contents and disassembly.

## Inferred behaviour
- Guard reads a writable global int at 0x00104088 (`.data`, initial value 5) and compares it with 5;
  reconstructed as `static int staticFive = 5` (name descriptive).
- Inside: `malloc(10)`, `exit(-1)` on failure. If the guard were false, `data` stays NULL and the
  following memmove would dereference NULL (behaviour preserved).
- Source `"AAAAAAAAAA"` (10 chars) on stack; `memmove(data, src, strlen(src)+1)` = 11 bytes into 10
  (off-by-one heap overflow); print; free.

## Uncertainties / omitted
- `.data` also contains ints 1 (0x0010408c) and 5 (0x00104090) not referenced by the test logic;
  they are not reconstructed (likely belong to the support code; purpose unknown).
- The 1-byte overflow lands in malloc chunk slack (10 bytes requested, 24 usable) so no
  observable corruption is expected in either program.

## Common to all test cases in this study

- **Scope.** "Application-defined" = every non-external, non-thunk function Ghidra created,
  minus compiler/C-runtime scaffolding (`_DT_INIT`, the PLT stub `FUN_00101020`, `entry`
  (`_start`), the TM-clone register/deregister helpers, `_FINI_0`/`_INIT_0`
  (`__do_global_dtors_aux`/`frame_dummy`) and `_DT_FINI`). These were identified by their position and
  standard GCC shape and are not reconstructed.
- **Support helper block.** Every binary contains the same block of 38 small helpers (print
  wrappers, hex decoders, constant-returning predicates, and 18 empty 7-byte functions). Their
  names in `reconstructed.c` (e.g. `printLine`) are descriptive names chosen from observed behaviour,
  not recovered symbols. The 18 empty functions have no callers (Ghidra shows only .eh_frame data references); their
  purpose cannot be determined from the binary.
- **`printLongLongLine`.** Both the long and long-long printers use the identical `"%ld\n"` format in the
  binary; this is preserved.
- **Entry point.** The `entry` stub passes the `main` function to `__libc_start_main`; the
  reconstruction supplies a normal `int main(void)`.
- **Differences from Ghidra output.** Ghidra's `undefined*` types, `(ulong)` casts, and raw pointer
  arithmetic were replaced with typed C (arrays, structs, `size_t`, `wchar_t`). The `__ctype_b_loc() & 0x1000`
  test was expressed as `isxdigit()`. Behaviour (including out-of-bounds accesses) is intended to be identical,
  but stack/heap layout of a recompiled program can differ, so memory-corruption side effects may differ.

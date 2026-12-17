# Reconstruction notes: CWE416_Use_After_Free__malloc_free_char_06

## Approach
Rebuilt from Ghidra decompilation of `FUN_00101209`/`FUN_00101288` and the disassembly, which shows
two constant guards that Ghidra folded (it also restructured the code around the `exit` path).

## Inferred behaviour
- `data = NULL`. Guard 1 (`mov $5; cmp $5`): `malloc(100)`, `exit(-1)` on NULL, fill 99 `'A'` + NUL,
  `free(data)`.
- Guard 2 (same pattern): `printLine(data)` on the freed block -> use after free.

## Uncertainties
- What is printed depends on allocator metadata written into the freed chunk (glibc tcache stores a
  mangled next-pointer and a key in the first 16 bytes), so the output is allocator/ASLR dependent.
- Observed: in every run both programs print one short line of non-ASCII bytes (5 bytes ending in 0x05
  in all six runs) that changes from run to run, then exit normally. This is consistent with a
  pointer-derived value; exact equality cannot be tested.

## Significant differences from Ghidra output
- Guards restored; Ghidra's inverted `if (__s != NULL) {...} exit(-1)` shape replaced by the
  straight-line structure seen in the disassembly.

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

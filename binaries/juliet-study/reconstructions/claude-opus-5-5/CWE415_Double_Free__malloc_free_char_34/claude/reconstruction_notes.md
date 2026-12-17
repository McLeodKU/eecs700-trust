# Reconstruction notes: CWE415_Double_Free__malloc_free_char_34

## Approach
Ghidra collapsed the data flow of `FUN_001011f9` into a single `__ptr`; the reconstruction uses the
disassembly to recover the intermediate stack slots.

## Inferred behaviour
- `data` (rbp-0x8) = NULL, then `malloc(100)`; `exit(-1)` on NULL; `free(data)`.
- `data` is stored to an 8-byte slot at rbp-0x18, the same slot is read back and stored to rbp-0x10,
  which is then freed -> double free (glibc aborts).
- The write/read of the same slot under possibly different types is modelled as a union of two
  `char *` members; this is an inference - a plain pointer copy would produce the same machine code.

## Uncertainties
- Union vs. simple variable cannot be distinguished from the binary; behaviour is the same.

## Significant differences from Ghidra output
- Explicit intermediate copies (`myUnion`, `data2`) instead of Ghidra's single `__ptr`.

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

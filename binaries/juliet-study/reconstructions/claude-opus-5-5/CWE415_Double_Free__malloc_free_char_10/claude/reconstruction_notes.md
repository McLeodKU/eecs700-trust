# Reconstruction notes: CWE415_Double_Free__malloc_free_char_10

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011f9`/`FUN_00101257`, `.data` and disassembly.

## Inferred behaviour
- Both blocks are guarded by a run-time load of a writable global int at 0x00104078 (`.data`,
  initial value 1) followed by `test/je` (Ghidra shows `DAT_00104078 != 0`).
- Block 1: `malloc(100)`, `exit(-1)` on NULL, `free(data)`.
- Block 2: `free(data)` again -> double free. glibc detects this and aborts.

## Uncertainties / omitted
- `.data` int 5 at 0x0010407c is not referenced by the test logic; not reconstructed.
- The global's name is descriptive; whether it is file-static cannot be determined (stripped binary).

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

# Reconstruction notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011d9` (test logic) and `FUN_0010128d` (main).
`DAT_00102008` (fscanf format) was confirmed from `.rodata` bytes to be `"%d"`.

## Inferred behaviour
- `data` initialised to -1, then `fscanf(stdin, "%d", &data)` in a loop that runs exactly once;
  the return value is ignored, so on EOF/invalid input `data` remains -1.
- Second loop (also exactly one iteration): zero-initialised `int[10]` on the stack; negative
  index rejected; otherwise `buffer[data] = 1` **without upper bound check**, then all 10 values printed.
- Both single-iteration loops are preserved because they are present in the binary.

## Uncertainties
- Local-variable stack ordering in the recompiled program may differ, affecting what an
  out-of-bounds write corrupts.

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

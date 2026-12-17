# Reconstruction notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08

## Approach
Rebuilt from Ghidra decompilation of the four non-support functions and disassembly.

## Inferred behaviour
- `FUN_00101209` returns 1 and is the guard predicate; `FUN_00101214` returns 0 and has no callers.
  Both sit before the test logic (file-local helpers). Names are descriptive.
- `malloc(10)` bytes, `exit(-1)` on NULL; zeroed 40-byte local (`int[10]`) copied with
  `memmove(data, source, 40)` -> 30-byte heap overflow; `data[0]` printed; freed.

## Uncertainties
- `staticReturnsFalse` is unused; the `(void)staticReturnsFalse;` expression in `main` only
  suppresses an unused-function warning and has no runtime effect (no call is made).
- If the predicate returned 0, memmove would write through NULL (preserved).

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

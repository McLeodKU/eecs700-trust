# Reconstruction notes: CWE126_Buffer_Overread__malloc_char_memcpy_31

## Approach
Rebuilt from Ghidra decompilation of `FUN_00101229`/`FUN_001012e4`; disassembly checked (no hidden guards).

## Inferred behaviour
- `malloc(50)`, `exit(-1)` on NULL; filled with 49 `'A'` + NUL.
- The pointer is copied into two further locals (`local_18`, then `local_20`); the second copy is used
  for the copy and the free (data-flow preserved).
- `char dest[100]` (Ghidra `local_88[99]` + `local_25`) filled with 99 `'C'` + NUL;
  `memcpy(dest, data, strlen(dest))` reads 99 bytes from the 50-byte heap block (over-read);
  `dest[99] = 0`; printed; heap block freed.

## Uncertainties
- Bytes 50..98 of the copy come from heap memory beyond the allocation. Printed output stops at the
  NUL at index 49 that came from the heap string, so the over-read bytes are not visible in output.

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

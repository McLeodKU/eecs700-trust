# Reconstruction notes: CWE416_Use_After_Free__malloc_free_int64_t_05

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011f9`/`FUN_0010128a`, `.data` and disassembly.

## Inferred behaviour
- Guards load a writable int at 0x00104078 (`.data`, initial value 1) and test it (Ghidra shows
  `DAT_00104078 != 0`); reconstructed as `static int staticTrue = 1` (name descriptive).
- `malloc(800)`, `exit(-1)` on NULL; 100 8-byte stores of 5 (`int64_t` elements, inferred from the
  8-byte stride and the 64-bit printer `FUN_001013df`, `"%ld"`); `free`.
- Second guard: `data[0]` read from the freed block and printed -> use after free.

## Uncertainties / omitted
- The value read is allocator metadata (glibc tcache next-pointer, mangled with the chunk address),
  so the printed number differs between runs (ASLR). Observed: both programs print a value of about
  2.3e10 (~0x55xxxxxxx, i.e. a heap address >> 12) that changes on every run, then exit normally.
- `.data` ints 1 (0x0010407c) and 5 (0x00104080) are not referenced by the test logic; not reconstructed.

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

# Reconstruction notes: CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011e9`/`FUN_00101293` plus the disassembly of
`FUN_001011e9`, which shows a constant-true guard that Ghidra omits.

## Inferred behaviour
- `data` points to a local buffer at rbp-0x70 (100 bytes before the pointer slot at rbp-0x8 minus
  alignment; Ghidra shows `local_78[104]`, the reconstruction uses 100 consistent with
  `memset(...,99)` + terminator at index 99).
- Under an always-true guard (`mov $1; test; je`), `memset(data,'A',99); data[99]=0`.
- `dest` at rbp-0xb0 is zero-initialised for exactly 50 bytes (6 qword + 1 word stores); Ghidra
  shows `local_b8[64]`, reconstruction uses `char dest[50] = ""`.
- `strcpy(dest, data)` copies 100 bytes into the 50-byte buffer (overflow; in the original layout the
  write overlaps the source buffer), then `data` is printed.

## Uncertainties
- Buffer sizes are inferred from initialisation extents (50 zeroed bytes, 99+1 source bytes),
  not from declarations; Ghidra's 64/104 are stack-slot sizes including padding.
- The overlapping strcpy is undefined behaviour; printed output depends on libc and stack layout.

## Significant differences from Ghidra output
- Guard restored; array sizes 50/100 instead of 64/104.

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

# Reconstruction notes: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011d9`/`FUN_001012b6` and the disassembly of
`FUN_001011d9` (for alloca sizes, which Ghidra renders as fixed `auStack_*` arrays).

## Inferred behaviour
- Two alloca calls with size constants 0x198 and 0x328 (GCC `n + 8` pattern) -> 400 and 800 bytes.
  The element type is an 8-byte struct of two ints (inferred from the paired 4-byte zero stores
  and from the call to the two-int struct printer `FUN_0010153d`, which prints `"%d -- %d"`).
- No guard instruction exists before the selection of the 400-byte buffer (any `if(1)` was removed
  by the compiler).
- A 100-element local array is zeroed in a loop, then `memmove(data, source, 800)` overflows the
  400-byte allocation; the first element is printed.

## Uncertainties
- Struct field names are descriptive. Whether the second buffer was meant as a "good" buffer is
  not determinable; it is allocated and unused.
- The overflow writes into stack memory above the alloca area (in the original this region holds the
  zeroed source array); corruption effects in the recompiled program may differ.

## Significant differences from Ghidra output
- Ghidra shows fixed-size `auStack_810`/`auStack_4e0` arrays instead of alloca; reconstruction uses alloca.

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

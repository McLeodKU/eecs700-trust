# Reconstruction notes: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011d9` and `FUN_001012cf` plus the disassembly of
`FUN_001011d9`, which was needed to recover the alloca sizes and a guard that Ghidra removed.

## Inferred behaviour
- Two dynamic stack allocations: the size expressions use constants 0x12 and 0x13 (GCC's
  `n + 8` rounding pattern), inferred as `alloca(10)` and `alloca(11)`. The first (10 bytes) is
  selected as the destination; the second is never used.
- Guard at 0x00101249: `if (*(int *)0x00102090 == 5)`; `.rodata` 0x00102090 contains 5. Inside,
  `data = first buffer; data[0] = 0`. Restored as `GLOBAL_CONST_FIVE == 5`.
- Source `"AAAAAAAAAA"` (10 chars) built on the stack; loop copies `strlen + 1` = 11 bytes into the
  10-byte buffer (off-by-one overflow), then the result is printed with the puts wrapper.

## Uncertainties
- Exact alloca arguments are inferred from rounding constants; any n in the same
  `n + 8` formula with identical constants maps uniquely, but this was confirmed only by
  comparing the recompiled reconstruction's disassembly (constants 0x12/0x13 match; see behavioral_tests.txt).
- If the guard were false, `data` would be used uninitialised (behaviour preserved).

## Significant differences from Ghidra output
- Ghidra shows `auStack_60`/`auStack_80` fixed arrays instead of alloca and omits the guard.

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

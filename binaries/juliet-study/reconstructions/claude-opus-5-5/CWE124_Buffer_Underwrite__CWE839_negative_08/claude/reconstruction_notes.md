# Reconstruction notes: CWE124_Buffer_Underwrite__CWE839_negative_08

## Approach
Rebuilt from Ghidra decompilation of the four non-support functions; disassembly checked
(no guards hidden by the decompiler).

## Inferred behaviour
- `FUN_001011c9` returns 1 and is called twice as a guard; `FUN_001011d4` returns 0 and is unused.
- `data = -1`, then `data = -5` under the first guard.
- Under the second guard: zeroed `int[10]` on stack; `if (data < 10)` (`cmpl $9; jg`) then
  `buffer[data] = 1` -> writes 20 bytes **below** the array (underwrite); prints 10 values.
  Else-branch prints `"ERROR: Array index is negative."` (string as observed, even though the
  check is an upper-bound check).

## Uncertainties
- What lies at `buffer - 20` differs between the original and recompiled frames; in both tested
  builds the write did not affect output.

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

# Reconstruction notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31

## Approach
Rebuilt from Ghidra decompilation of `FUN_00101219`/`FUN_0010133d`; disassembly checked for
constant guards (none present).

## Inferred behaviour
- `fgets(buf, 14, stdin)` + `atoi`; on failure prints `fgets() failed.` and the index stays -1.
- The value is copied into a second local (`local_14`) and then into a third (`local_18`), which is
  the one used at the sink (data-flow copy preserved).
- `malloc(40)` (10 ints); `exit(-1)` on NULL; zero loop; negative check; `buffer[data] = 1`
  **without upper-bound check** (heap out-of-bounds write); prints 10 values; `free`.

## Uncertainties
- Heap metadata corrupted by out-of-bounds writes depends on the allocator state; the
  recompiled program has the same allocation sequence, but this is not guaranteed in general.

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

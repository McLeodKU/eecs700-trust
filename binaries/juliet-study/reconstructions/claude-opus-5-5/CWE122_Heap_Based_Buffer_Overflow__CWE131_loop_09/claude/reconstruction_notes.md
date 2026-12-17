# Reconstruction notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011f9`/`FUN_00101292`, disassembly and `.rodata`.

## Inferred behaviour
- Guard: read-only int at 0x00102088 (value 1) tested with `test/je`; Ghidra omits it.
  Restored as `GLOBAL_CONST_TRUE` (descriptive name).
- `malloc(10)` (bytes), `exit(-1)` on NULL.
- A zeroed 10-int local array (40 bytes; Ghidra `local_48`/`local_38`/`local_28`) is copied element-wise
  into the 10-byte block -> 30-byte heap overflow. First element printed, then freed.

## Uncertainties / omitted
- `.rodata` also holds ints 0 (0x0010208c) and 5 (0x00102090) with no reference from the test logic;
  not reconstructed.
- If the guard were false, `data` is NULL and the loop would fault (preserved).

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

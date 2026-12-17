# Reconstruction notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09

## Approach
Rebuilt from Ghidra decompilation of `FUN_00101219`/`FUN_001012b2`, plus disassembly and
`.rodata` contents for a guard Ghidra omits.

## Inferred behaviour
- Guard: load of a read-only int at 0x0010208c (value 1) followed by `test/je`. Ghidra treats it as
  constant true and removes the branch; restored as `GLOBAL_CONST_TRUE` (descriptive name).
- `malloc(50)`, `exit(-1)` on NULL, `data[0] = 0`.
- Local `char source[100]` (rbp-0x70, terminator stored at rbp-0xd = index 99) filled with 99 `'C'`.
- `snprintf(data, 100, "%s", source)` -> writes 100 bytes into a 50-byte heap block (overflow),
  then prints and frees.

## Uncertainties
- If the guard were false, `data` would be NULL at snprintf (behaviour preserved).
- Effects of corrupting the next heap chunk depend on allocator state (top chunk here).

## Significant differences from Ghidra output
- Guard restored; Ghidra's `local_78[99]`+`local_15` merged into `char source[100]`.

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

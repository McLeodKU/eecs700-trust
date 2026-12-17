# Reconstruction notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011e9` (test logic) and `FUN_001012b4` (main),
cross-checked against string references in `.rodata`.

## Inferred behaviour
- Reads up to 13 chars from stdin with `fgets(buf, 14, stdin)`; on success `data = atoi(buf)`,
  on failure prints `fgets() failed.` and `data` stays -1.
- Zero-initialised `int[10]` on the stack (Ghidra: `local_48`/`local_38`/`local_28` = 40 bytes).
- If `data < 0` prints an error; otherwise writes `1` to `buffer[data]` **without an upper bound
  check** (stack out-of-bounds write for `data >= 10`), then prints all 10 elements.
- The disassembly shows two always-true guards (`mov $5,%eax; cmp $5,%eax; jne` at 0x1011f8 and
  0x10124f) around the input block and the array block. Ghidra's decompiler removed them; the
  reconstruction restores them as `if (STATIC_CONST_FIVE == 5)` (value 5 observed as an immediate).

## Uncertainties
- Stack ordering of `buffer`, `inputBuffer` and `data` in the recompiled program is chosen by GCC
  and may differ from the original, so out-of-bounds writes may corrupt different neighbours.
- The name `STATIC_CONST_FIVE` is descriptive; only the immediate value 5 is observed.

## Significant differences from Ghidra output
- Ghidra omits the two constant guards; the reconstruction includes them (identical behaviour).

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

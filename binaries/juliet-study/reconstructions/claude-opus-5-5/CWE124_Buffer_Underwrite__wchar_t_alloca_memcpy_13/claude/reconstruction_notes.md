# Reconstruction notes: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011e9`/`FUN_001012c1`, plus disassembly and
`.rodata` (for the alloca size and a guard that Ghidra removed).

## Inferred behaviour
- `alloca` size constant 0x198 (GCC `n + 8` pattern) -> 400 bytes = 100 `wchar_t` (4-byte, Linux).
  Filled with 99 `L'A'` and terminated.
- Guard reads read-only int at 0x00102090 (= 5) and compares with 5; inside, `data = buffer - 8`
  (pointer 32 bytes below the allocation). Restored as `GLOBAL_CONST_FIVE == 5`.
- Local `wchar_t source[100]` filled with 99 `L'C'` + terminator; `memcpy(data, source, 400)`;
  `data[99] = 0`; printed with the wide-line helper (`wprintf("%ls\n")`).

## Uncertainties
- The alloca region is at the bottom of the frame, so `buffer - 8` lies below the stack pointer;
  the write therefore hits whatever the callee (`memcpy`) uses. Outcome is layout and libc dependent.
- Observed: both the original and the reconstruction terminate with SIGSEGV (exit 139) before
  printing; buffered stdout (pipe) is lost, so not even "Calling bad()..." appears. Whether the
  `wprintf` output would appear after earlier byte-oriented `puts` calls could not be observed.
- If the guard were false, `data` is used uninitialised (preserved).

## Significant differences from Ghidra output
- Ghidra shows `awStack_340[102]` instead of alloca, and omits the guard.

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

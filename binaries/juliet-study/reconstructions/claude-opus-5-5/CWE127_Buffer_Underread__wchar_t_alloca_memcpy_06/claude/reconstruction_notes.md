# Reconstruction notes: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011e9`/`FUN_001012ba` plus disassembly (alloca size,
immediate-constant guard).

## Inferred behaviour
- `alloca` size constant 0x198 (`n + 8` pattern) -> 400 bytes = 100 `wchar_t`; filled with 99 `L'A'`
  and terminated.
- Guard `mov $5; cmp $5; jne` (always true) -> `data = buffer - 8` (32 bytes before the allocation).
- `wchar_t dest[100]` filled with 99 `L'C'` + terminator; `memcpy(dest, data, 400)` copies 32 bytes of
  stale stack memory followed by the first 92 buffer elements (`L'A'`); `dest[99] = 0` then
  overwrites the last one; printed with
  `wprintf("%ls\n")`.

## Uncertainties
- The first 8 wide characters copied are stale stack data below the stack pointer; their content is
  undefined and may contain invalid wide characters.
- The wide print follows byte-oriented `puts` output on the same stream; glibc stream orientation
  affects whether it is emitted. Observed: no wide-string line appears in stdout for either program
  (only the two `puts` lines), consistent with `wprintf` failing on a byte-oriented stream.

## Significant differences from Ghidra output
- alloca instead of `awStack_340[102]`; guard restored.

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

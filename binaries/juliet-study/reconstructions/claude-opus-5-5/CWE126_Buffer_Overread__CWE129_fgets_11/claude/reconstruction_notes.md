# Reconstruction notes: CWE126_Buffer_Overread__CWE129_fgets_11

## Approach
Rebuilt from Ghidra decompilation of `FUN_001011e9`/`FUN_0010129c`; disassembly checked.

## Inferred behaviour
- Both blocks are guarded by calls to the support predicate `FUN_00101752` (returns 1).
- `fgets(buf, 14, stdin)` + `atoi`; failure message `fgets() failed.`; index defaults to -1.
- Zeroed 10-int stack array; negative index prints `ERROR: Array index is negative` (no period,
  as in the binary); otherwise prints `buffer[data]` with **no upper-bound check** (over-read).

## Uncertainties
- Values printed for out-of-range indices are whatever lies on the stack beyond the array; they
  depend on frame layout and may differ between the original and the recompiled program.
- Observed: the recompiled `bad()` frame layout is identical to the original (data at rbp-0x4,
  input at rbp-0x12, array at rbp-0x40), but index 10 reads an uninitialised padding slot whose
  value changes on every run of the *original* too (ASLR), so exact comparison is not possible.
  The far over-read crashes with SIGSEGV or SIGBUS depending on the randomised stack address in
  both programs.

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

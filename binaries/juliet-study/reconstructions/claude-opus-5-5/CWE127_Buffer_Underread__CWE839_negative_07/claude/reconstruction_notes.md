# Reconstruction notes: CWE127_Buffer_Underread__CWE839_negative_07

## Approach
Ghidra's decompilation of `FUN_001011c9` is heavily simplified (it propagated `data = -5`, removed the
"unreachable" else-block at 0x0010121e, and rendered the read of `buffer[-5]` as an uninitialised
`uStack_4c`). The reconstruction was therefore built from the **disassembly** of `FUN_001011c9`,
`.data` and `.rodata`, with Ghidra output used for the overall structure.

## Inferred behaviour
- `data = -1` (rbp-0x4). Guard 1: `.data` int at 0x00104060 (initial value 5) `== 5` -> `data = -5`.
- Guard 2 (same global): zero 40 bytes at rbp-0x30 (`int buffer[10]`); `if (data <= 9)` print
  `buffer[data]` via the int printer, else print `"ERROR: Array index is too big."` (string at
  0x00102008, the block Ghidra removed).
- `buffer[-5]` is rbp-0x44, i.e. 20 bytes below the array and below the stack pointer (the frame is
  0x30 bytes), so it reads stale stack memory.
- The global is writable (`.data`), so the guard is a genuine run-time load; reconstructed as
  `static int staticFive = 5` (name descriptive).

## Uncertainties / omitted
- The printed value is stale stack content and is not defined by the program.
- `.data` also holds ints 1 (0x00104064) and 5 (0x00104068) unreferenced by the test logic; not reconstructed.

## Significant differences from Ghidra output
- Else-branch with "ERROR: Array index is too big." restored; explicit array and index instead of `uStack_4c`.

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

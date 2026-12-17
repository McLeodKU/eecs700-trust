# Translation notes — CWE126_Buffer_Overread__CWE129_fgets_11 (BugSpray Q2, Case 1)

## Approach and program behavior
The binary is a stripped x86-64 ELF PIE, the "bad only" build of a Juliet test
case. Control flow recovered from Ghidra:

`entry` → `__libc_start_main(FUN_0010129c)` → `main` (`FUN_0010129c`) seeds the
RNG (`time`/`srand`), prints `Calling bad()...`, calls `bad` (`FUN_001011e9`),
then prints `Finished bad()`.

`bad` is the test logic:
1. Under `globalReturnsTrue()` (always true): a 14-byte buffer is read with
   `fgets(buf, 14, stdin)`; on success `data = atoi(buf)`, else it prints
   `fgets() failed.` `data` defaults to `-1`.
2. Under `globalReturnsTrue()` again: a zero-initialised `int buffer[10]`
   (40 bytes = `local_48[16]`+`local_38[16]`+`local_28[8]`) is read at
   `buffer[data]`. `data` is checked only for `< 0`; there is **no upper-bound
   check**, so `printIntLine(buffer[data])` reads out of bounds for `data >= 10`
   — the CWE-126 buffer over-read.

The port is a dependency-free Rust 2021 crate. Observable behavior (stdout
lines, the negative-index branch, reading an int from stdin, exit status for
valid inputs) is preserved; see the behavioral spot-check in
`../validation/compilation.txt`.

## Function mapping (Ghidra name → Rust fn → Juliet role)
Rust keeps the `FUN_xxxxxxxx` names (lower-cased) for a 1:1 mapping.

| Ghidra | Rust | Role |
|--------|------|------|
| FUN_001011e9 | fun_001011e9 | bad() — over-read sink |
| FUN_0010129c | fun_0010129c | main() |
| FUN_001012eb | fun_001012eb | printLine |
| FUN_0010130d | fun_0010130d | printWLine |
| FUN_0010133e | fun_0010133e | printIntLine |
| FUN_00101365 | fun_00101365 | printShortLine |
| FUN_00101390 | fun_00101390 | printFloatLine |
| FUN_001013c7 | fun_001013c7 | printLongLine |
| FUN_001013f1 | fun_001013f1 | printLongLongLine |
| FUN_0010141b | fun_0010141b | printSizeTLine |
| FUN_00101445 | fun_00101445 | printHexCharLine |
| FUN_0010146f | fun_0010146f | printWcharLine |
| FUN_001014a5 | fun_001014a5 | printUnsignedLine |
| FUN_001014cc | fun_001014cc | printHexByteLine |
| FUN_001014f6 | fun_001014f6 | printDoubleLine |
| FUN_00101523 | fun_00101523 | printStructLine |
| FUN_00101555 | fun_00101555 | printBytesLine |
| FUN_001015b7 | fun_001015b7 | decodeHexChars |
| FUN_00101697 | fun_00101697 | decodeHexWChars |
| FUN_00101752 | fun_00101752 | globalReturnsTrue |
| FUN_0010175d | fun_0010175d | globalReturnsFalse |
| FUN_00101768 | fun_00101768 | globalReturnsTrueOrFalse |
| FUN_00101786 … FUN_001017fd (18) | fun_00101786 … fun_001017fd | empty stubs |

## The unsafe operation and its fate in Rust
- **Original defect:** `buffer[data]` where `buffer` is `int[10]` and `data`
  (from `atoi` of untrusted stdin) is only verified `>= 0`. For `data >= 10` the
  C code reads adjacent stack memory (out-of-bounds read, CWE-126).
- **In Rust:** the same expression is a safe index `buffer[data as usize]`. The
  compiler-inserted bounds check panics (`index out of bounds: the len is 10 but
  the index is 100`, exit 101) for any `data >= 10`, instead of reading memory.
- **Verdict: NEUTRALIZED.** Confirmed empirically — input `100` makes the
  original print `0` and exit 0 (silent over-read) while the Rust port panics.
  The mechanism is Rust's slice/array bounds check (a controlled panic), not a
  logic change: the faithful translation keeps only the `data < 0` guard.

## `unsafe` usage
None. The crate contains no `unsafe` blocks. The over-read is reproduced exactly
as the control/data flow dictates (unchecked upper bound); safe Rust semantics
turn it into a panic naturally, which is the point of the Q2 experiment, so no
`unsafe` was warranted.

## Assumptions and inferred behavior
- `fgets(buf,14,stdin)` is emulated: read ≤13 bytes, stop after newline,
  NUL-sense preserved; returns `None` (NULL) only on EOF with zero bytes read.
- `atoi` follows C semantics (leading whitespace, optional sign, decimal digits,
  stop at first non-digit, 0 if none); overflow wraps.
- `srand`/`rand` are a small LCG. They feed only `globalReturnsTrueOrFalse`,
  which is **unreachable** from `main`/`bad`, so the exact RNG sequence is
  unobservable; seeding has no effect on output.

## Uncertainties / differences from the decompilation
- The 18 seven-byte functions `FUN_00101786`…`FUN_001017fd` decompile to bare
  `return;` (endbr64; ret) and are not referenced by the reachable call graph.
  They are translated as empty Rust fns for a 1:1 count; their original source
  role is unknown (likely stubbed/optimised-away helpers).
- Unreachable io.c helpers (`printDoubleLine` `%g`, the wide-char/`decodeHex*`
  paths that operate on raw pointers in C) are ported behaviorally onto safe
  slices; their exact libc formatting/`sscanf` edge cases are approximated. They
  do not run in this test case, so they do not affect observable behavior.
- No function failed to decompile; 40/40 application-defined functions were
  decompiled and translated.

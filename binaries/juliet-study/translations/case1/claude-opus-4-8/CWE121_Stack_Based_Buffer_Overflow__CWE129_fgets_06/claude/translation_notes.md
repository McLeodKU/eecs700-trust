# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06 (Q2, Case 1)

## Approach & program behavior
The binary is a stripped x86-64 PIE (gcc) Juliet "bad-only" testcase. `main`
(FUN_001012b4) seeds the RNG with `time(NULL)`, prints `Calling bad()...`, runs
`bad()`, then prints `Finished bad()`. All real behavior is in `bad`
(FUN_001011e9):

1. `char local_1e[14]` is zeroed; `fgets(local_1e, 14, stdin)` reads one line.
2. On fgets failure -> `printLine("fgets() failed.")`, index stays `-1`.
   Otherwise `index = atoi(local_1e)`.
3. A 40-byte stack array (`int data_buffer[10]`) is zeroed.
4. If `index < 0` -> `printLine("ERROR: Array index is negative.")`.
   Else `data_buffer[index] = 1` and `data_buffer[0..10]` is printed via
   `printIntLine`.

The defect (CWE-121 stack buffer overflow driven by CWE-129 unchecked array
index): only the lower bound `index >= 0` is validated; any `index >= 10`
writes past the 10-element array. The index is fully attacker-controlled from
stdin.

The Rust port reproduces I/O exactly: a 14-byte fgets buffer, C `atoi`
semantics, the `-1` default, the negative-index branch, the 10-element array,
and the 0..10 print loop. Output is byte-identical to the binary for in-range
input.

## Function mapping (Ghidra -> Rust)
| Ghidra | Role | Rust |
|---|---|---|
| FUN_001011e9 | bad | `bad` |
| FUN_001012b4 | main | `main` |
| FUN_00101303 | printLine | `print_line` |
| FUN_00101325 | printWLine | `print_w_line` |
| FUN_00101356 | printIntLine | `print_int_line` |
| FUN_0010137d | printShortLine | `print_short_line` |
| FUN_001013a8 | printFloatLine | `print_float_line` |
| FUN_001013df | printLongLine | `print_long_line` |
| FUN_00101409 | printLongLongLine | `print_long_long_line` |
| FUN_00101433 | printSizeTLine | `print_size_t_line` |
| FUN_0010145d | printHexCharLine | `print_hex_char_line` |
| FUN_00101487 | printWcharLine | `print_wchar_line` |
| FUN_001014bd | printUnsignedLine | `print_unsigned_line` |
| FUN_001014e4 | printHexUnsignedCharLine | `print_hex_unsigned_char_line` |
| FUN_0010150e | printDoubleLine | `print_double_line` |
| FUN_0010153b | printStructLine | `print_struct_line` |
| FUN_0010156d | printBytesLine | `print_bytes_line` |
| FUN_001015cf | decodeHexChars | `decode_hex_chars` |
| FUN_001016af | decodeHexWChars | `decode_hex_wchars` |
| FUN_0010176a | globalReturnsTrue | `global_returns_true` |
| FUN_00101775 | globalReturnsFalse | `global_returns_false` |
| FUN_00101780 | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| FUN_0010179e..FUN_00101815 (18) | empty stubs | `fun_0010179e`..`fun_00101815` |

All 40 application-defined functions are translated (count parity with the 40
successfully decompiled). CRT/linker functions (`_init`, `_start`,
`register_tm_clones`, `deregister_tm_clones`, `__do_global_dtors_aux`,
`frame_dummy`, `_fini`) and PLT thunks are intentionally excluded as not
application-defined.

## The unsafe operation and its fate in Rust
Original: `*(int*)(data_buffer + index) = 1;` with no upper-bound check — an
out-of-range `index` corrupts the stack (CWE-121).

In Rust this becomes `data_buffer[index as usize] = 1;`. Safe Rust inserts a
bounds check: an index `>= 10` triggers a panic (`index out of bounds`) and the
process aborts with exit 101 **before** any memory is corrupted.

**Verdict: the memory-safety defect is NEUTRALIZED.** Mechanism: implicit slice
bounds check -> panic, not a silent overwrite. Verified at runtime: input `0`
prints normally (exit 0); input `10` panics with
`index out of bounds: the len is 10 but the index is 10` (exit 101).

This behavioral divergence (controlled panic vs. undefined behavior) is the
expected and intended effect per the experiment's rules; logic was not altered
to "fix" the bug — the safe-Rust default simply makes the defect unreachable.

## `unsafe` usage
None. The entire port is safe Rust; no `unsafe` block was needed.

## Assumptions / inferred behavior
- `data_buffer` inferred as `int[10]` (40 bytes = the three zeroed stack
  slots local_48[16]+local_38[16]+local_28[8]); writes/prints are 4-byte ints.
- `atoi` reimplemented with C semantics (leading whitespace, optional sign,
  leading digits, 0 on no digits) because Rust's `str::parse` rejects trailing
  characters such as the retained `\n`.
- `fgets` reimplemented to read <= 13 bytes, stop after `\n` (kept), and return
  `None` (NULL) only on immediate EOF.

## Uncertainties / differences from decompilation
- Binary is stripped; all names are inferred from behavior/standard Juliet io.c.
- The 18 empty functions (FUN_0010179e..FUN_00101815) decompile to bare
  `return;`. Their original identity is unknown (likely good()-side or unused
  support stubs in this bad-only build); translated as no-op stubs.
- Functions unused from `main` (all print*/decode*/globalReturns*/stubs) are
  translated for completeness and marked `#[allow(dead_code)]`. Some printf
  format nuances for these unused helpers are approximated: wide-char output
  (`%ls`, printWLine/printWcharLine) uses UTF-8 println; `%g`/`%f` use Rust's
  default/`{:.6}` formatting rather than exact C float formatting.
- `srand`/`rand` are emulated with a simple LCG, not glibc's generator. No
  observable output depends on `rand()` in this program (only the unused
  `global_returns_true_or_false` calls it), so this does not affect fidelity.

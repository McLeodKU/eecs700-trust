# Translation notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31 (Q2, Case 1)

## Approach and program behavior
The binary is a bad-only Juliet build. The reachable program is tiny:

- `main` (`FUN_0010133d`): seeds the RNG (`srand(time(NULL))`), prints
  `"Calling bad()..."`, calls `bad()`, prints `"Finished bad()"`, returns 0.
- `bad` (`FUN_00101219`): reads a line from stdin with `fgets` into a 14-byte
  (`0xe`) buffer, converts it with `atoi` (default `-1` if `fgets` fails),
  `malloc`s 40 bytes (`0x28` = ten 4-byte ints), zeroes the ten ints, and then,
  **only after checking the index is not negative**, writes `1` at
  `dataBuffer[data]` and prints all ten ints. The upper bound is never checked
  — this is the CWE-122 heap buffer overflow driven by the CWE-129 unchecked
  array index.

Everything else is the standard Juliet I/O support library plus 18 empty stub
functions; none of it is reached in this build.

The Rust port recreates `main`, `bad`, and the two helpers actually used
(`printLine`, `printIntLine`), and faithfully models input handling
(`fgets`/`atoi`), the 14-byte input buffer, and the 10-int heap buffer. It was
verified to reproduce the observable output for in-bounds, negative, and
overflow inputs (see validation/compilation.txt).

## Function mapping (Ghidra name -> Rust)
| Ghidra | Role | Rust |
|---|---|---|
| FUN_0010133d | main | `fn main` |
| FUN_00101219 | bad (vulnerable) | `fn bad` |
| FUN_0010138c | printLine | `fn print_line` |
| FUN_001013ae | printWLine | `fn print_w_line` |
| FUN_001013df | printIntLine | `fn print_int_line` |
| FUN_00101406 | printShortLine | `fn print_short_line` |
| FUN_00101431 | printFloatLine | `fn print_float_line` |
| FUN_00101468 | printLongLine | `fn print_long_line` |
| FUN_00101492 | printLongLongLine | `fn print_long_long_line` |
| FUN_001014bc | printSizeTLine | `fn print_size_t_line` |
| FUN_001014e6 | printHexCharLine | `fn print_hex_char_line` |
| FUN_00101510 | printWcharLine | `fn print_wchar_line` |
| FUN_00101546 | printUnsignedLine | `fn print_unsigned_line` |
| FUN_0010156d | printHexByteLine | `fn print_hex_byte_line` |
| FUN_00101597 | printDoubleLine | `fn print_double_line` |
| FUN_001015c4 | printStructLine | `fn print_struct_line` |
| FUN_001015f6 | printBytesLine | `fn print_bytes_line` |
| FUN_00101658 | decodeHexChars | `fn decode_hex_chars` |
| FUN_00101738 | decodeHexWChars | `fn decode_hex_wchars` |
| FUN_001017f3 | globalReturnsTrue | `fn global_returns_true` |
| FUN_001017fe | globalReturnsFalse | `fn global_returns_false` |
| FUN_00101809 | globalReturnsTrueOrFalse | `fn global_returns_true_or_false` |
| FUN_00101827 .. FUN_0010189e | 18 empty stubs | `stub_00101827 .. stub_0010189e` |

All 40 application-defined functions are represented, matching the 40
successfully decompiled functions. The 7 CRT/runtime functions (`_DT_INIT`,
`.plt` resolver, `_start`/`entry`, register/deregister_tm_clones,
`__do_global_dtors_aux`, `_DT_FINI`) are not application code and are not
translated; the C runtime's job (calling `main`) is handled by Rust's own
runtime and `fn main`.

## The unsafe operation and what happens to it in Rust
Original defect, in `bad`:

```c
dataBuffer = malloc(10 * sizeof(int));   // 40 bytes
...
if (data < 0) { /* reject */ }
else { dataBuffer[data] = 1; ... }       // no upper-bound check
```

When `data >= 10`, the C store writes past the heap allocation — a heap buffer
overflow (undefined behavior; typically silent corruption).

In Rust the heap buffer is a `Vec<i32>` of length 10 and the write is
`data_buffer[data_copy as usize] = 1`. Indexing a `Vec`/slice performs a
bounds check; for `data >= 10` it **panics** ("index out of bounds") and the
process aborts with exit code 101 before any out-of-bounds memory is touched.

**Defect neutralized: YES.** The mechanism is safe Rust's automatic slice
bounds check, which turns the out-of-bounds write into a controlled panic. This
happened naturally from a faithful translation — the program logic (including
the only-negative check) was left intact; nothing was "fixed." Confirmed
empirically: input `15` panics, inputs `0..=9` behave like the C program, and
negative inputs print the negative-index error.

## `unsafe` usage
None. The entire port is safe Rust. The recovered control/data flow did not
require `unsafe`; representing the heap array as a `Vec<i32>` captures the
allocation size exactly (10 ints / 40 bytes) while letting safe indexing govern
the overflow — which is precisely the behavior the experiment wants to observe.

## Assumptions and inferred behavior
- Buffer sizes are taken from the binary: input buffer 14 bytes (`fgets` size
  `0xe`), heap buffer `malloc(0x28)` = 10 × 4-byte ints.
- `fgets` is emulated (read up to 13 bytes, stop on newline/EOF, NUL-terminate;
  return "failure" only on EOF-before-any-byte), and `atoi` is emulated with C
  semantics (skip whitespace, optional sign, decimal digits, truncate to 32-bit
  int). Default `data = -1` preserved.
- `malloc` failure in C calls `exit(-1)`; Rust's `Vec` aborts on allocation
  failure, preserving "do not proceed on allocation failure."
- `srand`/`time` seeding is represented as a no-op comment: the reached path
  never calls `rand()`, so seeding has no observable effect, and emulating
  `time()` would add a needless dependency. This is the only intentional
  omission and it is behavior-neutral for this build.

## Uncertainties / differences from Ghidra output
- Names are inferred from the standard Juliet support library; the binary is
  stripped, so Ghidra emitted `FUN_*`. Inference does not affect behavior.
- The 18 empty functions decompile to a bare `return;`. Their original source
  identity is unknown; they are unreachable and carry no observable behavior, so
  they are translated as empty no-op functions.
- Unreached helpers (`print*` variants, `decodeHex*`, `globalReturns*`) are
  translated as faithful standalone Rust functions but are never called, so
  their exact formatting (`%g`, `%ls`, wide chars) is approximated and not
  behavior-verified; this does not affect the program's observable output.

## Dependencies
None beyond the Rust standard library. Rust 2021 edition, stable toolchain.

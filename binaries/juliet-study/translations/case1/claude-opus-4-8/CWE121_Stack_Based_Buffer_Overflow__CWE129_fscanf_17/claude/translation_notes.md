# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17

## Source material
Binary + Ghidra v7.0.0 decompilation only (`../ghidra/decompiled.c`). The ELF is
stripped (x86:LE:64, gcc), so all symbols are Ghidra `FUN_<addr>` defaults. Function
roles below are inferred from behavior, not from any external source.

## Overall program behavior
"Bad-only" Juliet build. `main` (FUN_0010128d) seeds the C RNG with `time(NULL)`,
prints `Calling bad()...`, calls `bad` (FUN_001011d9), prints `Finished bad()`, and
returns 0. Everything the program actually does is in `bad`:

1. `int index = -1;`
2. `fscanf(stdin, "%d", &index);` — read one integer from stdin (format constant
   `DAT_00102008` = `"%d"`; the error string `DAT_00102010` = `"ERROR: Array index is negative."`).
3. `int data[10] = {0};` — a 40-byte stack array (decompiled as `undefined1 [16] + [16] + undefined8`).
4. If `index < 0` → print the error string and stop.
5. Else `data[index] = 1;` then print all 10 elements with `printf("%d\n", ...)`.

The `for (...; <1; ...)` loops around the read and the body are Juliet's idiomatic
single-iteration wrappers and are preserved as `for _ in 0..1`.

## The memory-safety defect (CWE-121 / CWE-129)
`index` is attacker-controlled (read from stdin) and validated only for the lower
bound (`index < 0`). There is **no upper-bound check**, so any `index >= 10` writes
`1` past the end of the 10-int stack array — an out-of-bounds stack write
(CWE-121 stack buffer overflow driven by CWE-129 improper array-index validation).

### What happens in Rust
The write is translated faithfully as `data[index as usize] = 1;` with only the
original lower-bound guard kept. No upper-bound check was added (that would alter
program logic). In safe Rust, indexing a `[i32; 10]` is **bounds-checked**: when
`index >= 10` the program **panics** (`index out of bounds: the len is 10 but the
index is 10`) and exits with status 101, instead of corrupting the stack.

**Defect neutralized: YES.** Mechanism: Rust's built-in slice/array bounds check
converts the unsafe out-of-bounds write into a deterministic panic. No `unsafe` is
used anywhere in the crate, so the memory-unsafe write is not reproducible. Observable
behavior for in-range and negative inputs is identical to the C original; only the
overflow case differs (controlled panic vs. undefined memory corruption), which is
exactly the Q2 outcome being measured.

## Function mapping (Ghidra → Rust)
| Ghidra | Role | Rust |
|---|---|---|
| FUN_0010128d | main | `fn main` |
| FUN_001011d9 | bad (vulnerable) | `fn bad` |
| FUN_001012dc | printLine | `fn print_line` |
| FUN_001012fe | printWLine | `fn print_w_line` |
| FUN_0010132f | printIntLine | `fn print_int_line` |
| FUN_00101356 | printShortLine | `fn print_short_line` |
| FUN_00101381 | printFloatLine | `fn print_float_line` |
| FUN_001013b8 | printLongLine | `fn print_long_line` |
| FUN_001013e2 | printLongLongLine | `fn print_long_long_line` |
| FUN_0010140c | printSizeTLine | `fn print_size_t_line` |
| FUN_00101436 | printHexCharLine | `fn print_hex_char_line` |
| FUN_00101460 | printWcharLine | `fn print_wchar_line` |
| FUN_00101496 | printUnsignedLine | `fn print_unsigned_line` |
| FUN_001014bd | printHexByteLine | `fn print_hex_byte_line` |
| FUN_001014e7 | printDoubleLine | `fn print_double_line` |
| FUN_00101514 | printStructLine | `fn print_struct_line` |
| FUN_00101546 | printBytes | `fn print_bytes` |
| FUN_001015a8 | decodeHexChars | `fn decode_hex_chars` |
| FUN_00101688 | decodeHexWChars | `fn decode_hex_wchars` |
| FUN_00101743 | globalReturnsTrue | `fn global_returns_true` |
| FUN_0010174e | globalReturnsFalse | `fn global_returns_false` |
| FUN_00101759 | globalReturnsTrueOrFalse | `fn global_returns_true_or_false` |
| FUN_00101777..FUN_001017ee (18) | empty/unused | `empty_fns::fn_<addr>` |

Only `main`, `bad`, `print_line`, and `print_int_line` are reachable at run time; the
remaining 36 functions are Juliet io.c helpers linked in but never called in this
build. They are translated for completeness and marked `#[allow(dead_code)]`.

## `unsafe` usage
None. The entire crate is safe Rust. The defect's neutralization therefore follows
purely from safe-Rust array bounds checking.

## Assumptions / inferred behavior
- `fscanf(stdin,"%d")` is emulated by `scanf_int`: skip leading whitespace, read an
  optional sign + decimal digits, parse as `i32`. On no match the target keeps its
  initial `-1` (matching fscanf leaving the argument unmodified), which yields the
  negative-index error branch.
- `srand(time(NULL))` is reproduced structurally (seed a thread-local RNG from the
  clock). The RNG only feeds `global_returns_true_or_false`, which is dead code; the
  exact glibc `rand()` sequence is **not** reproduced and is not observable here.

## Uncertainties / differences from the decompilation
- `decode_hex_chars` / `decode_hex_wchars`: the exact `sscanf`/`swscanf` format
  constants (`DAT_00102098`, `DAT_001020a0`) were not byte-inspected; they are hex
  conversions (`%x`-style). Translated to safe slice-based hex decoding matching the
  decompiled control flow. These functions are unused, so this does not affect
  observable behavior.
- The empty functions (FUN_00101777..FUN_001017ee) carry no recoverable semantics
  beyond "return"; represented as empty Rust functions.
- CRT/runtime functions (`entry`/_start, `_DT_INIT`, `_INIT_0`, `_FINI_0`,
  `_DT_FINI`, FUN_00101020/120/150) are not application code and are provided by the
  Rust runtime rather than translated.
- Overflow-case divergence is expected and intended (panic vs. C undefined behavior).

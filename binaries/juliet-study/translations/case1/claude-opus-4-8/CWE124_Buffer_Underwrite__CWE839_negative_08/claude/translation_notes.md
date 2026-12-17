# Translation notes — CWE124_Buffer_Underwrite__CWE839_negative_08 (Q2, Case 1)

## Program behavior

Stripped x86-64 PIE ELF, gcc, Juliet "bad-only" build. `main` (`FUN_0010126c`)
seeds the C RNG with `srand(time(NULL))`, prints `Calling bad()...`, calls
`bad()` (`FUN_001011df`), then prints `Finished bad()`.

`bad()`:
1. `data = -1;`
2. `if (staticReturnsTrue()) data = -5;`  — always taken, so `data = -5`.
3. `if (staticReturnsTrue()) { ... }`      — always taken.
4. Inside: `int buffer[10] = {0};` (40 bytes: the decompiler shows two 16-byte
   zeroings plus one 8-byte zeroing = 10 × 4-byte ints).
5. `if (data < 10)` — **only the upper bound is checked**, never a lower bound.
   With `data = -5` this is true.
6. `buffer[data] = 1;` — writes at index −5: a stack **buffer underwrite**
   (CWE-124), reached through an unchecked **negative array index** (CWE-839).
7. `for (i=0..10) printIntLine(buffer[i]);` prints the ten in-bounds elements.
   The `else` branch (`printLine("ERROR: Array index is negative.")`) is dead
   because `data < 10` is always true for the negative `data`.

In the C binary the underwrite silently corrupts stack memory below `buffer`,
the ten in-bounds ints remain `0`, and the program prints ten `0` lines and
exits 0.

## Function mapping (Ghidra name → Rust)

Genuine source functions (all translated):

| Ghidra            | Rust                                  | Role |
|-------------------|---------------------------------------|------|
| FUN_0010126c      | `main`                                | main: seed RNG, run bad() |
| FUN_001011df      | `bad`                                 | the defect |
| FUN_001011c9      | `static_returns_true`                 | returns 1 |
| FUN_001011d4      | `static_returns_false`                | returns 0 (unused by bad) |
| FUN_001012bb      | `io::print_line`                      | puts |
| FUN_001012dd      | `io::print_w_line`                    | wprintf %ls |
| FUN_0010130e      | `io::print_int_line`                  | %d |
| FUN_00101335      | `io::print_short_line`                | %hd |
| FUN_00101360      | `io::print_float_line`                | %f |
| FUN_00101397      | `io::print_long_line`                 | %ld |
| FUN_001013c1      | `io::print_long_long_line`            | %ld |
| FUN_001013eb      | `io::print_size_t_line`               | %zu |
| FUN_00101415      | `io::print_hex_char_line`             | %02x (signed char) |
| FUN_0010143f      | `io::print_wchar_line`                | %ls (single wchar) |
| FUN_00101475      | `io::print_unsigned_line`             | %u |
| FUN_0010149c      | `io::print_hex_byte_line`             | %02x (byte) |
| FUN_001014c6      | `io::print_double_line`               | %g |
| FUN_001014f3      | `io::print_struct_line`               | %d -- %d |
| FUN_00101525      | `io::print_bytes_line`                | hex dump |
| FUN_00101587      | `io::decode_hex_chars`                | sscanf "%02x" loop |
| FUN_00101667      | `io::decode_hex_wchars`               | swscanf L"%02x" loop |
| FUN_00101722      | `io::global_returns_true`             | returns 1 |
| FUN_0010172d      | `io::global_returns_false`            | returns 0 |
| FUN_00101738      | `io::global_returns_true_or_false`    | rand() % 2 |

Only `main`, `bad`, `static_returns_true`, `io::print_int_line`, and
`io::print_line` lie on the reachable execution path; the rest are the Juliet
`io.c` library, translated for fidelity and marked `#[allow(dead_code)]`.

Omitted (recorded in `ghidra/function_inventory.csv`):
- CRT/compiler glue (`entry`/`_start`, `_DT_INIT`, `_DT_FINI`, `_FINI_0`,
  `FUN_00101020`, `FUN_00101110`, `FUN_00101140`): provided by the Rust runtime.
- 18 empty 7-byte stub functions `FUN_00101756`–`FUN_001017cd`: no behavior.

## The unsafe operation and what happens to it in Rust

Original defect: `buffer[data] = 1` with `data = -5` and only an upper-bound
check — an out-of-bounds write before the array (stack underwrite).

In Rust: `buffer` is `[i32; 10]` (same size/type as the binary). The faithful
transcription `buffer[data as usize] = 1` keeps the signed `data` and the single
`data < 10` guard. Rust arrays index by `usize`, so `-5i32 as usize` becomes
`18446744073709551611`; the compiler-inserted **bounds check panics**
(`index out of bounds`, exit 101) instead of writing out of bounds.

**Defect neutralized: yes.** The mechanism is Rust's array bounds check (not a
typed-integer or `unsafe` effect): the silent stack underwrite becomes a
deterministic panic, with no memory corruption. This is allowed to happen
naturally per the task constraints; `unsafe` was deliberately NOT used to
reproduce the bug.

## `unsafe` blocks

Two small `unsafe` blocks, neither reproducing the defect:
1. `main`: `time(NULL)` + `srand(...)` via libc `extern "C"`, to mirror the
   binary's RNG seeding exactly. No observable effect on output.
2. `io::global_returns_true_or_false`: libc `rand() % 2`, so the (unused) helper
   uses the binary's exact RNG rather than a substitute. Unreachable at runtime.

Both are justified only by fidelity to the binary's library calls; dropping them
would not change the program's observable behavior on the reachable path.

## Behavioral differences from the binary (recorded)

Because the defect is neutralized, observable behavior diverges:
- C binary: prints `Calling bad()...`, ten `0` lines, `Finished bad()`; exit 0.
- Rust port: prints `Calling bad()...`, then panics at the `buffer[data]` write
  before any integer is printed; `Finished bad()` is never reached; exit 101.

This divergence is the expected, documented consequence of safe-Rust bounds
checking and is the core finding for research question Q2.

## Assumptions and uncertainties

- `buffer` inferred as `int[10]` (signed `%d` prints, 40-byte zeroed region,
  `data < 10` upper bound) — consistent across the decompilation.
- `data` is a signed 32-bit int (negative literals, signed `<` comparison).
- The 18 empty tail stubs and CRT glue carry no application semantics; omitting
  them does not change behavior.
- `print_double_line`/`print_float_line`/`print_g` formatting approximates C's
  `%g`/`%f`; exact digit formatting is irrelevant to the reachable path and was
  not bit-matched (these helpers are unused).
- `decode_hex_chars` / `decode_hex_wchars` reimplement the `sscanf("%02x")`
  logic with standard hex parsing; faithful to the control flow (hex-digit
  guards, early returns) but unused, so not exercised.
- Original compiler version/flags and the Ghidra version are not recoverable
  from the stripped binary / MCP server (left unknown in `metadata.json`).

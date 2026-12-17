# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02

BugSpray Q2 (Case 1). Source of truth: the stripped x86-64 ELF binary and
Ghidra's decompilation (`../ghidra/decompiled.c`). No original source was
consulted.

## Program behavior

This is a **bad-only** build (OMITGOOD): the only vulnerable path present is
`bad()`. `main` seeds the CRT RNG, then brackets the single call to `bad()`
with status lines.

Original observable behavior (binary):

```
Calling bad()...
0 -- 0
Finished bad()
```

exit status 0, while **silently overflowing** a 50-element stack buffer.

`bad()` (Ghidra `FUN_001011d9`):
- Allocates `dataBadBuffer` = 50 `twoIntsStruct` (400 bytes) and `dataGoodBuffer`
  = 100 `twoIntsStruct` (800 bytes). (In the binary these are fixed stack arrays
  `auStack_4e0[408]` / `auStack_810[816]` — GCC lowered the constant-size
  `ALLOCA` to stack slots; `dataGoodBuffer` is unused on the bad path.)
- `data = dataBadBuffer` — the pointer that will be written through can hold
  only 50 structs (**the flaw**).
- Zero-initializes `source[100]` (`local_348[200]` ints).
- `memmove(data, source, 100 * sizeof(twoIntsStruct))` = 800 bytes copied into a
  400-byte buffer → **400-byte stack buffer overflow (CWE-121)**.
- `printStructLine(&data[0])` prints `0 -- 0`.

## Data structures / sizes (recovered)

- `twoIntsStruct { i32 int_one; i32 int_two; }` — 8 bytes (8-byte element stride
  in both the `source` init loop and the 800-byte memmove).
- `BAD_BUFFER_LEN = 50`, `GOOD_BUFFER_LEN = 100`, `SOURCE_LEN = 100`. Sizes are
  preserved exactly in Rust.

## Function mapping (Ghidra → Rust)

| Ghidra        | Rust                           | Role                       |
|---------------|--------------------------------|----------------------------|
| FUN_001011d9  | `bad`                          | vulnerable sink            |
| FUN_001012b6  | `main`                         | entry / harness            |
| FUN_00101305  | `print_line`                   | printLine (puts)           |
| FUN_00101327  | `print_wline`                  | printWLine                 |
| FUN_00101358  | `print_int_line`               | printIntLine               |
| FUN_0010137f  | `print_short_line`             | printShortLine             |
| FUN_001013aa  | `print_float_line`             | printFloatLine             |
| FUN_001013e1  | `print_long_line`              | printLongLine (%ld)        |
| FUN_0010140b  | `print_long_long_line`         | printLongLongLine (%ld)    |
| FUN_00101435  | `print_size_t_line`            | printSizeTLine             |
| FUN_0010145f  | `print_hex_char_line`          | printHexCharLine           |
| FUN_00101489  | `print_wchar_line`             | printWcharLine             |
| FUN_001014bf  | `print_unsigned_line`          | printUnsignedLine          |
| FUN_001014e6  | `print_hex_byte_line`          | printHexByteLine           |
| FUN_00101510  | `print_double_line`            | printDoubleLine (%g)       |
| FUN_0010153d  | `print_struct_line`            | printStructLine            |
| FUN_0010156f  | `print_bytes_line`             | printBytesLine             |
| FUN_001015d1  | `decode_hex_chars`             | decodeHexChars             |
| FUN_001016b1  | `decode_hex_wchars`            | decodeHexWChars            |
| FUN_0010176c  | `global_returns_true`          | globalReturnsTrue          |
| FUN_00101777  | `global_returns_false`         | globalReturnsFalse         |
| FUN_00101782  | `global_returns_true_or_false` | globalReturnsTrueOrFalse   |
| FUN_001017a0..FUN_00101817 | `stub_0010…` (18 fns) | empty no-op helpers   |

Only `main`, `bad`, `print_line`, and `print_struct_line` are on the observable
path. The other 37 functions (io.c testcasesupport helpers + 18 empty stubs) are
never reached in this bad-only build; they are translated faithfully and marked
`#![allow(dead_code)]` so the port represents the whole application.

## The unsafe operation and what happens to it in Rust

- **Original defect:** `memmove(data, source, 800)` where `data` addresses a
  400-byte (50-struct) buffer — a classic stack buffer overflow; in C this
  write succeeds silently and corrupts adjacent stack memory.
- **In Rust:** the equivalent copy is `data[..SOURCE_LEN].copy_from_slice(&source)`
  with `data.len() == 50` and `SOURCE_LEN == 100`. Forming the slice
  `data[..100]` is **bounds-checked** and panics
  (`range end index 100 out of range for slice of length 50`, exit 101)
  **before any out-of-bounds write occurs**.
- **Verdict: defect NEUTRALIZED (yes).** Mechanism = slice bounds check /
  panic. No `unsafe` and no memory corruption. Observable behavior **diverges**:
  the Rust port prints `Calling bad()...` then panics, instead of printing
  `0 -- 0` / `Finished bad()`. This divergence is the safety mechanism firing
  and is reported, not hidden. Per the task constraints, `unsafe` was *not* used
  to reproduce the overflow (the control/data flow does not require it).

## `unsafe` blocks

None. The entire port is safe Rust.

## Assumptions and inferred behavior

- `twoIntsStruct` layout inferred from the 8-byte element stride and the
  `%d -- %d` struct print; fields named `int_one`/`int_two` (Juliet convention).
- Function roles (printLine, printStructLine, globalReturns*, etc.) inferred
  from format strings and bodies; Ghidra names remain `FUN_*`/`DAT_*`.
- `DAT_0010206c = "%02x"` and `DAT_00102074 = L"%02x"` (read from the binary)
  are the sscanf/swscanf formats in the decode helpers.

## Uncertainties / differences from the decompilation

- `main`'s `srand(time(NULL))` seeds the CRT RNG. glibc `rand` is not reproduced
  bit-for-bit; a small self-contained LCG (`crand` module) stands in. This has
  **no observable effect** on the bad path (RNG is only consumed by the uncalled
  `global_returns_true_or_false`).
- `print_double_line` maps C `%g` to Rust `{}` (shortest form) — not
  byte-identical for all doubles; dead code here.
- `print_float_line` uses `{:.6}` to match `%f`'s 6 fractional digits.
- The 18 empty functions decompile to a bare `return;`; their original source
  identities are unknown, so they are represented as empty stubs named by
  address.
- CRT/PLT scaffolding (_start, frame_dummy, register/deregister_tm_clones,
  __do_global_dtors_aux, _init/_fini, PLT thunks) is compiler-generated and
  intentionally **not** translated; `main` is recreated directly.

## Completeness

All 41 application-defined functions were decompiled and translated (41/41).
The crate builds cleanly (`cargo build` and `--release`, no warnings/errors).

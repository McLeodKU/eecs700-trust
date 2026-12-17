# Translation notes: CWE124_Buffer_Underwrite__CWE839_negative_08

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 42 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011df): `data = -1`; if `FUN_001011c9()` (constant 1) then `data = -5`; if the predicate holds again, it zeroes a 10-int (40-byte) stack array and, when `data < 10`, stores 1 at `buffer[data]` and prints the 10 elements with `%d`; otherwise prints `ERROR: Array index is negative.`. Input-independent. `FUN_001011d4` (constant 0) has no callers.

## Defect and what happens to it in Rust
Only the upper bound is checked, so `buffer[-5] = 1` writes 4 bytes 20 bytes below the array (stack buffer underwrite, CWE-124/839). At -O0 that address is unused stack below the frame's locals, so natively nothing visible happens: ten `0` lines are printed and the program exits 0.
In Rust the store is `buffer[data as usize]`; `-5 as usize` is 2^64-5, which fails the bounds check and panics (`index out of bounds: the len is 10 but the index is 18446744073709551611`) before writing.

**Neutralized in Rust: yes.** The negative index becomes an out-of-range usize and safe indexing panics; the underwrite cannot happen.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011c9` | 0x001011c9 | test_util | `static_returns_true` |
| `FUN_001011d4` | 0x001011d4 | test_util | `static_returns_false` |
| `FUN_001011df` | 0x001011df | test_logic | `bad` |
| `FUN_0010126c` | 0x0010126c | main | `main` |
| `FUN_001012bb` | 0x001012bb | support_io | `io::print_line` |
| `FUN_001012dd` | 0x001012dd | support_io | `io::print_wline` |
| `FUN_0010130e` | 0x0010130e | support_io | `io::print_int_line` |
| `FUN_00101335` | 0x00101335 | support_io | `io::print_short_line` |
| `FUN_00101360` | 0x00101360 | support_io | `io::print_float_line` |
| `FUN_00101397` | 0x00101397 | support_io | `io::print_long_line` |
| `FUN_001013c1` | 0x001013c1 | support_io | `io::print_long_long_line` |
| `FUN_001013eb` | 0x001013eb | support_io | `io::print_size_t_line` |
| `FUN_00101415` | 0x00101415 | support_io | `io::print_hex_char_line` |
| `FUN_0010143f` | 0x0010143f | support_io | `io::print_wchar_line` |
| `FUN_00101475` | 0x00101475 | support_io | `io::print_unsigned_line` |
| `FUN_0010149c` | 0x0010149c | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014c6` | 0x001014c6 | support_io | `io::print_double_line` |
| `FUN_001014f3` | 0x001014f3 | support_io | `io::print_struct_line` |
| `FUN_00101525` | 0x00101525 | support_io | `io::print_bytes_line` |
| `FUN_00101587` | 0x00101587 | support_util | `io::decode_hex_chars` |
| `FUN_00101667` | 0x00101667 | support_util | `io::decode_hex_wchars` |
| `FUN_00101722` | 0x00101722 | support_util | `io::global_returns_true` |
| `FUN_0010172d` | 0x0010172d | support_util | `io::global_returns_false` |
| `FUN_00101738` | 0x00101738 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101756` | 0x00101756 | empty_stub | `io::empty_01` |
| `FUN_0010175d` | 0x0010175d | empty_stub | `io::empty_02` |
| `FUN_00101764` | 0x00101764 | empty_stub | `io::empty_03` |
| `FUN_0010176b` | 0x0010176b | empty_stub | `io::empty_04` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_05` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_06` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_07` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_08` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_09` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_10` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_11` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_12` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_13` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_14` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_15` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_16` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_17` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_18` |

The support-block names are descriptive names chosen from observed behaviour (not recovered
symbols). Entry/CRT scaffolding (`_DT_INIT`, PLT stub, `entry`/_start, TM-clone helpers,
`_INIT_0`/`_FINI_0`, `_DT_FINI`) is not application code and is not translated; Rust's own
runtime replaces it. `main`'s `srand((uint)time(NULL))` is kept.

## Assumptions, uncertainties, differences from the decompilation
- **stdout orientation.** The binary mixes narrow (`puts`/`printf`) and wide (`wprintf`) output on one
  `FILE`. glibc fixes the orientation at the first write and silently fails writes of the other
  kind; the port models this (`io::orient`). Wide output is converted as in the "C" locale (ASCII
  only; stops at the first non-ASCII char). Observed in the container: wide lines vanish after the
  first `puts`.
- **Buffering.** C stdout is fully buffered on a pipe; Rust's is line-buffered. Output only differs
  when a process dies abnormally (see fuzzing.txt).
- **Formatting.** `%f`/`%g` are reimplemented (`io::c_fmt_f`, `io::c_fmt_g`); `%02x` of a signed
  `char` sign-extends as in C. Both `long` printers use `"%ld"` in the binary, so they do here too.
- **`atoi`.** Modelled as glibc does it: `(int)strtol(...)` (saturate to 64-bit, then truncate).
- **Unused helpers.** Most support functions are not called by this test; they are translated for
  completeness and marked `#[allow(dead_code)]`. The 18 empty functions have no callers in the binary.
- Ghidra's `undefined*` types, `(ulong)` casts and pointer arithmetic were replaced by typed Rust
  (arrays, slices, `Vec`, `Option`); the stack/heap layout of the original (which decides what the
  out-of-bounds access corrupts) is not reproduced.


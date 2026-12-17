# Translation notes: CWE126_Buffer_Overread__CWE129_fgets_11

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011e9): `data = -1`; if `globalReturnsTrue()` (support FUN_00101752, constant 1) it reads one line with `fgets(buf, 14, stdin)` into a 14-byte buffer and sets `data = atoi(buf)` (printing `fgets() failed.` on EOF). If the predicate holds again it zeroes a 10-int (40-byte) stack array and, if `data < 0`, prints `ERROR: Array index is negative` (no trailing period in this binary); otherwise prints `buffer[data]` with `%d`.

## Defect and what happens to it in Rust
Only `data >= 0` is checked before reading `*(int *)(buffer + data*4)`, so `data >= 10` reads past the 40-byte stack array (buffer over-read, CWE-126/129). Natively small overreads print stack garbage or zero and exit 0 (e.g. 10..100 here), far ones fault (SIGSEGV/SIGBUS for >= 1000 and the large values).
In Rust the read is `buffer[data as usize]`, which panics (`index out of bounds: the len is 10 but the index is N`) for every `data >= 10` instead of reading adjacent memory.

**Neutralized in Rust: yes.** Safe indexing bounds-checks the read; any index >= 10 panics, so no adjacent stack memory is disclosed.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_0010129c` | 0x0010129c | main | `main` |
| `FUN_001012eb` | 0x001012eb | support_io | `io::print_line` |
| `FUN_0010130d` | 0x0010130d | support_io | `io::print_wline` |
| `FUN_0010133e` | 0x0010133e | support_io | `io::print_int_line` |
| `FUN_00101365` | 0x00101365 | support_io | `io::print_short_line` |
| `FUN_00101390` | 0x00101390 | support_io | `io::print_float_line` |
| `FUN_001013c7` | 0x001013c7 | support_io | `io::print_long_line` |
| `FUN_001013f1` | 0x001013f1 | support_io | `io::print_long_long_line` |
| `FUN_0010141b` | 0x0010141b | support_io | `io::print_size_t_line` |
| `FUN_00101445` | 0x00101445 | support_io | `io::print_hex_char_line` |
| `FUN_0010146f` | 0x0010146f | support_io | `io::print_wchar_line` |
| `FUN_001014a5` | 0x001014a5 | support_io | `io::print_unsigned_line` |
| `FUN_001014cc` | 0x001014cc | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014f6` | 0x001014f6 | support_io | `io::print_double_line` |
| `FUN_00101523` | 0x00101523 | support_io | `io::print_struct_line` |
| `FUN_00101555` | 0x00101555 | support_io | `io::print_bytes_line` |
| `FUN_001015b7` | 0x001015b7 | support_util | `io::decode_hex_chars` |
| `FUN_00101697` | 0x00101697 | support_util | `io::decode_hex_wchars` |
| `FUN_00101752` | 0x00101752 | support_util | `io::global_returns_true` |
| `FUN_0010175d` | 0x0010175d | support_util | `io::global_returns_false` |
| `FUN_00101768` | 0x00101768 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101786` | 0x00101786 | empty_stub | `io::empty_01` |
| `FUN_0010178d` | 0x0010178d | empty_stub | `io::empty_02` |
| `FUN_00101794` | 0x00101794 | empty_stub | `io::empty_03` |
| `FUN_0010179b` | 0x0010179b | empty_stub | `io::empty_04` |
| `FUN_001017a2` | 0x001017a2 | empty_stub | `io::empty_05` |
| `FUN_001017a9` | 0x001017a9 | empty_stub | `io::empty_06` |
| `FUN_001017b0` | 0x001017b0 | empty_stub | `io::empty_07` |
| `FUN_001017b7` | 0x001017b7 | empty_stub | `io::empty_08` |
| `FUN_001017be` | 0x001017be | empty_stub | `io::empty_09` |
| `FUN_001017c5` | 0x001017c5 | empty_stub | `io::empty_10` |
| `FUN_001017cc` | 0x001017cc | empty_stub | `io::empty_11` |
| `FUN_001017d3` | 0x001017d3 | empty_stub | `io::empty_12` |
| `FUN_001017da` | 0x001017da | empty_stub | `io::empty_13` |
| `FUN_001017e1` | 0x001017e1 | empty_stub | `io::empty_14` |
| `FUN_001017e8` | 0x001017e8 | empty_stub | `io::empty_15` |
| `FUN_001017ef` | 0x001017ef | empty_stub | `io::empty_16` |
| `FUN_001017f6` | 0x001017f6 | empty_stub | `io::empty_17` |
| `FUN_001017fd` | 0x001017fd | empty_stub | `io::empty_18` |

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


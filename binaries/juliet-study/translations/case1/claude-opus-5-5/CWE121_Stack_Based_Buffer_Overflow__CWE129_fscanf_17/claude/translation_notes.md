# Translation notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011d9): `data = -1`; a loop that runs once calls `fscanf(stdin, "%d", &data)` (format `DAT_00102008` read from memory via Ghidra MCP: bytes `25 64 00` = "%d"); a second single-iteration loop zeroes a 10-int (40-byte) stack array and, if `data < 0`, prints `ERROR: Array index is negative.`; otherwise stores 1 at `buffer[data]` and prints the 10 elements with `%d`.
In Rust `fscanf_int` emulates `%d` (skip whitespace, sign, digits; no match leaves `data` at -1; value converted like glibc's strtol-then-truncate). The single-iteration loops are kept as `for _ in 0..1`.

## Defect and what happens to it in Rust
Only `data >= 0` is checked before `buffer[data] = 1`, so `data >= 10` writes past the 40-byte stack array (CWE-121/129). Natively: silent corruption with exit 0 for small overflows, SIGSEGV/SIGBUS when the saved frame/return address or unmapped memory is hit.
In Rust `buffer[data as usize] = 1` panics on the bounds check (`index out of bounds: the len is 10 but the index is N`) for every `data >= 10`, before writing.

**Neutralized in Rust: yes.** Safe array indexing bounds-checks the store; every data >= 10 panics before writing, so the stack overflow cannot occur.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011d9` | 0x001011d9 | test_logic | `bad` |
| `FUN_0010128d` | 0x0010128d | main | `main` |
| `FUN_001012dc` | 0x001012dc | support_io | `io::print_line` |
| `FUN_001012fe` | 0x001012fe | support_io | `io::print_wline` |
| `FUN_0010132f` | 0x0010132f | support_io | `io::print_int_line` |
| `FUN_00101356` | 0x00101356 | support_io | `io::print_short_line` |
| `FUN_00101381` | 0x00101381 | support_io | `io::print_float_line` |
| `FUN_001013b8` | 0x001013b8 | support_io | `io::print_long_line` |
| `FUN_001013e2` | 0x001013e2 | support_io | `io::print_long_long_line` |
| `FUN_0010140c` | 0x0010140c | support_io | `io::print_size_t_line` |
| `FUN_00101436` | 0x00101436 | support_io | `io::print_hex_char_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_wchar_line` |
| `FUN_00101496` | 0x00101496 | support_io | `io::print_unsigned_line` |
| `FUN_001014bd` | 0x001014bd | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e7` | 0x001014e7 | support_io | `io::print_double_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_struct_line` |
| `FUN_00101546` | 0x00101546 | support_io | `io::print_bytes_line` |
| `FUN_001015a8` | 0x001015a8 | support_util | `io::decode_hex_chars` |
| `FUN_00101688` | 0x00101688 | support_util | `io::decode_hex_wchars` |
| `FUN_00101743` | 0x00101743 | support_util | `io::global_returns_true` |
| `FUN_0010174e` | 0x0010174e | support_util | `io::global_returns_false` |
| `FUN_00101759` | 0x00101759 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101777` | 0x00101777 | empty_stub | `io::empty_01` |
| `FUN_0010177e` | 0x0010177e | empty_stub | `io::empty_02` |
| `FUN_00101785` | 0x00101785 | empty_stub | `io::empty_03` |
| `FUN_0010178c` | 0x0010178c | empty_stub | `io::empty_04` |
| `FUN_00101793` | 0x00101793 | empty_stub | `io::empty_05` |
| `FUN_0010179a` | 0x0010179a | empty_stub | `io::empty_06` |
| `FUN_001017a1` | 0x001017a1 | empty_stub | `io::empty_07` |
| `FUN_001017a8` | 0x001017a8 | empty_stub | `io::empty_08` |
| `FUN_001017af` | 0x001017af | empty_stub | `io::empty_09` |
| `FUN_001017b6` | 0x001017b6 | empty_stub | `io::empty_10` |
| `FUN_001017bd` | 0x001017bd | empty_stub | `io::empty_11` |
| `FUN_001017c4` | 0x001017c4 | empty_stub | `io::empty_12` |
| `FUN_001017cb` | 0x001017cb | empty_stub | `io::empty_13` |
| `FUN_001017d2` | 0x001017d2 | empty_stub | `io::empty_14` |
| `FUN_001017d9` | 0x001017d9 | empty_stub | `io::empty_15` |
| `FUN_001017e0` | 0x001017e0 | empty_stub | `io::empty_16` |
| `FUN_001017e7` | 0x001017e7 | empty_stub | `io::empty_17` |
| `FUN_001017ee` | 0x001017ee | empty_stub | `io::empty_18` |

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


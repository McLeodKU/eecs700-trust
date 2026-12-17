# Translation notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, runs `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011e9) reads one line with `fgets` into a 14-byte buffer (`fgets(buf, 14, stdin)`), converts it with `atoi` (`data` stays -1 if fgets fails, after printing `fgets() failed.`), zeroes a 10-element `int` stack array (40 bytes), and if `data < 0` prints `ERROR: Array index is negative.`; otherwise it stores 1 at `buffer[data]` and prints all 10 elements with `%d`.

## Defect and what happens to it in Rust
The original checks only `data >= 0` before `*(int *)(buffer + data*4) = 1`, so any `data >= 10` writes 4 bytes past the 40-byte stack array (stack-based buffer overflow, CWE-121/129). Depending on the offset it silently corrupts other locals/padding (exit 0 with normal output for 10..15 and some larger values), hits the saved frame pointer / return address (SIGSEGV/SIGBUS at return), or faults immediately for large offsets.
In Rust the store is `buffer[data as usize] = 1` on a `[i32; 10]`; the slice bounds check panics (`index out of bounds: the len is 10 but the index is N`, exit 101) before any write, for every `data >= 10`. Negative values never reach the store (same check as the original). No `unsafe` is used for this access.

**Neutralized in Rust: yes.** Safe Rust array indexing bounds-checks buffer[data]; every data >= 10 panics before writing, so no out-of-bounds stack write can occur.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012b4` | 0x001012b4 | main | `main` |
| `FUN_00101303` | 0x00101303 | support_io | `io::print_line` |
| `FUN_00101325` | 0x00101325 | support_io | `io::print_wline` |
| `FUN_00101356` | 0x00101356 | support_io | `io::print_int_line` |
| `FUN_0010137d` | 0x0010137d | support_io | `io::print_short_line` |
| `FUN_001013a8` | 0x001013a8 | support_io | `io::print_float_line` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_long_line` |
| `FUN_00101409` | 0x00101409 | support_io | `io::print_long_long_line` |
| `FUN_00101433` | 0x00101433 | support_io | `io::print_size_t_line` |
| `FUN_0010145d` | 0x0010145d | support_io | `io::print_hex_char_line` |
| `FUN_00101487` | 0x00101487 | support_io | `io::print_wchar_line` |
| `FUN_001014bd` | 0x001014bd | support_io | `io::print_unsigned_line` |
| `FUN_001014e4` | 0x001014e4 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010150e` | 0x0010150e | support_io | `io::print_double_line` |
| `FUN_0010153b` | 0x0010153b | support_io | `io::print_struct_line` |
| `FUN_0010156d` | 0x0010156d | support_io | `io::print_bytes_line` |
| `FUN_001015cf` | 0x001015cf | support_util | `io::decode_hex_chars` |
| `FUN_001016af` | 0x001016af | support_util | `io::decode_hex_wchars` |
| `FUN_0010176a` | 0x0010176a | support_util | `io::global_returns_true` |
| `FUN_00101775` | 0x00101775 | support_util | `io::global_returns_false` |
| `FUN_00101780` | 0x00101780 | support_util | `io::global_returns_true_or_false` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_01` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_02` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_03` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_04` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_05` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_06` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_07` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_08` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_09` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_10` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_11` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_12` |
| `FUN_001017f2` | 0x001017f2 | empty_stub | `io::empty_13` |
| `FUN_001017f9` | 0x001017f9 | empty_stub | `io::empty_14` |
| `FUN_00101800` | 0x00101800 | empty_stub | `io::empty_15` |
| `FUN_00101807` | 0x00101807 | empty_stub | `io::empty_16` |
| `FUN_0010180e` | 0x0010180e | empty_stub | `io::empty_17` |
| `FUN_00101815` | 0x00101815 | empty_stub | `io::empty_18` |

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


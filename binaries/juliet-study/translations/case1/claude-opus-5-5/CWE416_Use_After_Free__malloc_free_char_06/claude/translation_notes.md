# Translation notes: CWE416_Use_After_Free__malloc_free_char_06

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_00101209): `data = malloc(100)` (`exit(-1)` on NULL), filled with 99 `'A'` and terminated, `free(data)`, then `printLine(data)`. Input-independent.
In Rust `data` is an owning `Option<Vec<u8>>`; `free()` moves the allocation out and drops it, and `printLine` takes `Option<&[u8]>` (C's NULL check becomes `None`).

## Defect and what happens to it in Rust
`printLine(data)` reads the block after `free` (use after free, CWE-416). Natively the freed 112-byte chunk goes into the glibc tcache, whose `next`/`key` fields overwrite the first 16 bytes; `puts` then prints those bytes (a 5-byte mangled heap pointer, different on every run because of ASLR, occasionally an empty line) instead of the 99 `'A'`s. No crash: the program exits 0 with three lines of output, the middle one leaked heap metadata.
In Rust the use after free cannot be written in safe code: a literal transliteration (`drop(data); print_line(&data);`) fails with E0382 "borrow of moved value" (validation/compilation.txt). In the port, after `free` the slot is empty, so the later `printLine` receives `None` and prints nothing, as C's `printLine(NULL)` would. The program prints two lines and exits 0.

**Neutralized in Rust: yes.** Ownership forbids touching an allocation after it is released: the literal use after free is a compile error (E0382), and in the port the later use only sees an empty slot, so no freed memory is read.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101209` | 0x00101209 | test_logic | `bad` |
| `FUN_00101288` | 0x00101288 | main | `main` |
| `FUN_001012d7` | 0x001012d7 | support_io | `io::print_line` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_wline` |
| `FUN_0010132a` | 0x0010132a | support_io | `io::print_int_line` |
| `FUN_00101351` | 0x00101351 | support_io | `io::print_short_line` |
| `FUN_0010137c` | 0x0010137c | support_io | `io::print_float_line` |
| `FUN_001013b3` | 0x001013b3 | support_io | `io::print_long_line` |
| `FUN_001013dd` | 0x001013dd | support_io | `io::print_long_long_line` |
| `FUN_00101407` | 0x00101407 | support_io | `io::print_size_t_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_hex_char_line` |
| `FUN_0010145b` | 0x0010145b | support_io | `io::print_wchar_line` |
| `FUN_00101491` | 0x00101491 | support_io | `io::print_unsigned_line` |
| `FUN_001014b8` | 0x001014b8 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e2` | 0x001014e2 | support_io | `io::print_double_line` |
| `FUN_0010150f` | 0x0010150f | support_io | `io::print_struct_line` |
| `FUN_00101541` | 0x00101541 | support_io | `io::print_bytes_line` |
| `FUN_001015a3` | 0x001015a3 | support_util | `io::decode_hex_chars` |
| `FUN_00101683` | 0x00101683 | support_util | `io::decode_hex_wchars` |
| `FUN_0010173e` | 0x0010173e | support_util | `io::global_returns_true` |
| `FUN_00101749` | 0x00101749 | support_util | `io::global_returns_false` |
| `FUN_00101754` | 0x00101754 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_01` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_02` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_03` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_04` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_05` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_06` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_07` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_08` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_09` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_10` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_11` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_12` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_13` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_14` |
| `FUN_001017d4` | 0x001017d4 | empty_stub | `io::empty_15` |
| `FUN_001017db` | 0x001017db | empty_stub | `io::empty_16` |
| `FUN_001017e2` | 0x001017e2 | empty_stub | `io::empty_17` |
| `FUN_001017e9` | 0x001017e9 | empty_stub | `io::empty_18` |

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
- Ghidra folds the Juliet control-flow guards into straight-line code; the port follows the decompiled straight-line flow.
- Printing nothing for the post-free use is a consequence of modelling `free` as moving ownership out of an `Option` slot (the only safe representation of a released pointer); the original's printed bytes are allocator-state dependent and cannot be reproduced without `unsafe`, which the translation deliberately does not use.

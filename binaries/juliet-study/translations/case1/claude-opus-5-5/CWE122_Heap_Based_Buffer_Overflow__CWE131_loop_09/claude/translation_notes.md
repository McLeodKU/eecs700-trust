# Translation notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011f9) does `data = malloc(10)` (`exit(-1)` on NULL), zeroes a 40-byte local `int[10]`, copies its 10 ints into `data` element by element (`data[i] = source[i]`, i < 10), prints `data[0]` with `%d`, and frees `data`. Input-independent.
In Rust the allocation is a 10-byte `Vec<u8>` (same byte size as the malloc), accessed as 32-bit ints through `store_int`/`load_int` helpers.

## Defect and what happens to it in Rust
The allocation is 10 bytes but 10 ints (40 bytes) are written: a 30-byte heap buffer overflow (CWE-122/131, size computed without sizeof(int)). Natively it runs to completion (glibc's 10-byte request gets a 24-byte usable chunk; the overflow silently overwrites the next chunk/top header) and prints `0`; no crash was observed.
In Rust, the write of int #2 needs bytes 8..12 of a 10-byte slice; the slice range check panics (`range end index 12 out of range for slice of length 10`) before any out-of-bounds byte is written.

**Neutralized in Rust: yes.** The int-by-int copy goes through bounds-checked slice ranges on the 10-byte Vec, so the third store panics instead of writing past the allocation.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_00101292` | 0x00101292 | main | `main` |
| `FUN_001012e1` | 0x001012e1 | support_io | `io::print_line` |
| `FUN_00101303` | 0x00101303 | support_io | `io::print_wline` |
| `FUN_00101334` | 0x00101334 | support_io | `io::print_int_line` |
| `FUN_0010135b` | 0x0010135b | support_io | `io::print_short_line` |
| `FUN_00101386` | 0x00101386 | support_io | `io::print_float_line` |
| `FUN_001013bd` | 0x001013bd | support_io | `io::print_long_line` |
| `FUN_001013e7` | 0x001013e7 | support_io | `io::print_long_long_line` |
| `FUN_00101411` | 0x00101411 | support_io | `io::print_size_t_line` |
| `FUN_0010143b` | 0x0010143b | support_io | `io::print_hex_char_line` |
| `FUN_00101465` | 0x00101465 | support_io | `io::print_wchar_line` |
| `FUN_0010149b` | 0x0010149b | support_io | `io::print_unsigned_line` |
| `FUN_001014c2` | 0x001014c2 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014ec` | 0x001014ec | support_io | `io::print_double_line` |
| `FUN_00101519` | 0x00101519 | support_io | `io::print_struct_line` |
| `FUN_0010154b` | 0x0010154b | support_io | `io::print_bytes_line` |
| `FUN_001015ad` | 0x001015ad | support_util | `io::decode_hex_chars` |
| `FUN_0010168d` | 0x0010168d | support_util | `io::decode_hex_wchars` |
| `FUN_00101748` | 0x00101748 | support_util | `io::global_returns_true` |
| `FUN_00101753` | 0x00101753 | support_util | `io::global_returns_false` |
| `FUN_0010175e` | 0x0010175e | support_util | `io::global_returns_true_or_false` |
| `FUN_0010177c` | 0x0010177c | empty_stub | `io::empty_01` |
| `FUN_00101783` | 0x00101783 | empty_stub | `io::empty_02` |
| `FUN_0010178a` | 0x0010178a | empty_stub | `io::empty_03` |
| `FUN_00101791` | 0x00101791 | empty_stub | `io::empty_04` |
| `FUN_00101798` | 0x00101798 | empty_stub | `io::empty_05` |
| `FUN_0010179f` | 0x0010179f | empty_stub | `io::empty_06` |
| `FUN_001017a6` | 0x001017a6 | empty_stub | `io::empty_07` |
| `FUN_001017ad` | 0x001017ad | empty_stub | `io::empty_08` |
| `FUN_001017b4` | 0x001017b4 | empty_stub | `io::empty_09` |
| `FUN_001017bb` | 0x001017bb | empty_stub | `io::empty_10` |
| `FUN_001017c2` | 0x001017c2 | empty_stub | `io::empty_11` |
| `FUN_001017c9` | 0x001017c9 | empty_stub | `io::empty_12` |
| `FUN_001017d0` | 0x001017d0 | empty_stub | `io::empty_13` |
| `FUN_001017d7` | 0x001017d7 | empty_stub | `io::empty_14` |
| `FUN_001017de` | 0x001017de | empty_stub | `io::empty_15` |
| `FUN_001017e5` | 0x001017e5 | empty_stub | `io::empty_16` |
| `FUN_001017ec` | 0x001017ec | empty_stub | `io::empty_17` |
| `FUN_001017f3` | 0x001017f3 | empty_stub | `io::empty_18` |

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


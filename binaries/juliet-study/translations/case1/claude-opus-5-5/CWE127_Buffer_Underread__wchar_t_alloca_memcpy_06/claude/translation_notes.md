# Translation notes: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011e9): a stack (alloca) buffer of wide chars is filled with 99 `L'A'` and terminated; `data = dataBuffer - 8`; a local `wchar_t dest[100]` is filled with 99 `L'C'` and terminated; `memcpy(dest, data, 400)`; `dest[99] = 0`; `printWLine(dest)` (wprintf `%ls`). Input-independent.
Observable detail: stdout is already byte-oriented by `puts("Calling bad()...")`, so glibc's `wprintf` silently fails and the original prints no line for `dest`; the port's `io::print_wline` models the same orientation rule (it is not reached on this path because the port panics first).

## Defect and what happens to it in Rust
`data` points 32 bytes before the stack buffer, so the 400-byte memcpy reads 32 bytes below it (stack buffer under-read, CWE-127). Natively the read stays inside mapped stack memory and nothing crashes; the copied garbage is never visible because the wide print is dropped (see above), so the original prints only the two narrow lines and exits 0.
In Rust `-8isize as usize` makes `data_buffer[start..]` fail the slice range check and panic (`range start index 18446744073709551608 out of range for slice of length 100`) before any read.

**Neutralized in Rust: yes.** The before-the-buffer source pointer becomes an out-of-range slice start; the bounds check panics before the 400-byte read, so no memory outside the array is read.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012ba` | 0x001012ba | main | `main` |
| `FUN_00101309` | 0x00101309 | support_io | `io::print_line` |
| `FUN_0010132b` | 0x0010132b | support_io | `io::print_wline` |
| `FUN_0010135c` | 0x0010135c | support_io | `io::print_int_line` |
| `FUN_00101383` | 0x00101383 | support_io | `io::print_short_line` |
| `FUN_001013ae` | 0x001013ae | support_io | `io::print_float_line` |
| `FUN_001013e5` | 0x001013e5 | support_io | `io::print_long_line` |
| `FUN_0010140f` | 0x0010140f | support_io | `io::print_long_long_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_size_t_line` |
| `FUN_00101463` | 0x00101463 | support_io | `io::print_hex_char_line` |
| `FUN_0010148d` | 0x0010148d | support_io | `io::print_wchar_line` |
| `FUN_001014c3` | 0x001014c3 | support_io | `io::print_unsigned_line` |
| `FUN_001014ea` | 0x001014ea | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_double_line` |
| `FUN_00101541` | 0x00101541 | support_io | `io::print_struct_line` |
| `FUN_00101573` | 0x00101573 | support_io | `io::print_bytes_line` |
| `FUN_001015d5` | 0x001015d5 | support_util | `io::decode_hex_chars` |
| `FUN_001016b5` | 0x001016b5 | support_util | `io::decode_hex_wchars` |
| `FUN_00101770` | 0x00101770 | support_util | `io::global_returns_true` |
| `FUN_0010177b` | 0x0010177b | support_util | `io::global_returns_false` |
| `FUN_00101786` | 0x00101786 | support_util | `io::global_returns_true_or_false` |
| `FUN_001017a4` | 0x001017a4 | empty_stub | `io::empty_01` |
| `FUN_001017ab` | 0x001017ab | empty_stub | `io::empty_02` |
| `FUN_001017b2` | 0x001017b2 | empty_stub | `io::empty_03` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_04` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_05` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_06` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_07` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_08` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_09` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_10` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_11` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_12` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_13` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_14` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_15` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_16` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_17` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_18` |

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
- The alloca size is inferred as 100 wchar_t (400 bytes) from the 400-byte memcpy and index-99 terminator (Ghidra shows `awStack_340[102]`).
- The stdout-orientation model in `io` is not exercised on this test's path (the port panics before printing the wide line).

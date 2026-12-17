# Translation notes: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011e9): a stack (alloca) buffer of wide chars is filled with 99 `L'A'` and terminated; `data = dataBuffer - 8` (8 wchar_t = 32 bytes before it); a local `wchar_t source[100]` is filled with 99 `L'C'` and terminated; `memcpy(data, source, 400)`; `data[99] = 0`; `printWLine(data)` (wprintf `%ls`). Input-independent.
In Rust the alloca buffer is a `[i32; 100]` (`wchar_t` = i32), `data` is a signed element offset (-8) into it, and memcpy is a `copy_from_slice` of 100 elements.

## Defect and what happens to it in Rust
`data` points 32 bytes before the stack buffer, so the 400-byte memcpy writes 32 bytes below it (stack buffer underwrite, CWE-124). Natively this clobbers the frame (the saved pointers `local_18`/`local_10` sit next to the alloca area) and the process dies with SIGSEGV; its buffered `Calling bad()...` line is lost, so stdout is empty.
In Rust, `-8isize as usize` is 2^64-8; `data_buffer[start..]` fails the slice range check and panics (`range start index 18446744073709551608 out of range for slice of length 100`) before any write. Even if it had printed, the wide line would be dropped (stdout already byte-oriented), as in the original.

**Neutralized in Rust: yes.** The before-the-buffer pointer becomes an out-of-range slice start; the bounds check panics before the 400-byte copy, so no stack memory outside the array is written.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012c1` | 0x001012c1 | main | `main` |
| `FUN_00101310` | 0x00101310 | support_io | `io::print_line` |
| `FUN_00101332` | 0x00101332 | support_io | `io::print_wline` |
| `FUN_00101363` | 0x00101363 | support_io | `io::print_int_line` |
| `FUN_0010138a` | 0x0010138a | support_io | `io::print_short_line` |
| `FUN_001013b5` | 0x001013b5 | support_io | `io::print_float_line` |
| `FUN_001013ec` | 0x001013ec | support_io | `io::print_long_line` |
| `FUN_00101416` | 0x00101416 | support_io | `io::print_long_long_line` |
| `FUN_00101440` | 0x00101440 | support_io | `io::print_size_t_line` |
| `FUN_0010146a` | 0x0010146a | support_io | `io::print_hex_char_line` |
| `FUN_00101494` | 0x00101494 | support_io | `io::print_wchar_line` |
| `FUN_001014ca` | 0x001014ca | support_io | `io::print_unsigned_line` |
| `FUN_001014f1` | 0x001014f1 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010151b` | 0x0010151b | support_io | `io::print_double_line` |
| `FUN_00101548` | 0x00101548 | support_io | `io::print_struct_line` |
| `FUN_0010157a` | 0x0010157a | support_io | `io::print_bytes_line` |
| `FUN_001015dc` | 0x001015dc | support_util | `io::decode_hex_chars` |
| `FUN_001016bc` | 0x001016bc | support_util | `io::decode_hex_wchars` |
| `FUN_00101777` | 0x00101777 | support_util | `io::global_returns_true` |
| `FUN_00101782` | 0x00101782 | support_util | `io::global_returns_false` |
| `FUN_0010178d` | 0x0010178d | support_util | `io::global_returns_true_or_false` |
| `FUN_001017ab` | 0x001017ab | empty_stub | `io::empty_01` |
| `FUN_001017b2` | 0x001017b2 | empty_stub | `io::empty_02` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_03` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_04` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_05` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_06` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_07` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_08` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_09` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_10` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_11` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_12` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_13` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_14` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_15` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_16` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_17` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_18` |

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
- The alloca size is inferred as 100 wchar_t (400 bytes) from the 400-byte memcpy and index-99 terminator; Ghidra shows the stack region as `awStack_340[102]` (alignment padding).

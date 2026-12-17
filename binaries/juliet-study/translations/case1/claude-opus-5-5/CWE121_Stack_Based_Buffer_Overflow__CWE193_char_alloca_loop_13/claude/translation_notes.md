# Translation notes: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011d9) makes two alloca blocks, then, if the global int at 0x00102090 equals 5, sets `data` to the first block and `data[0] = 0`. A local `char source[11] = "AAAAAAAAAA"` is built, and a loop copies `strlen(source) + 1` = 11 bytes into `data`, which is then printed with `printLine`. Input-independent.
Details that Ghidra's decompilation drops were recovered via Ghidra MCP: the disassembly shows the alloca size expressions with constants 0x12 and 0x13 (GCC's rounding of `alloca(n)` adds 8, so n = 10 and 11), and the guard `cmp dword [0x00102090], 5`; `read_memory` shows 0x00102090 holds 5. In Rust the blocks are `[u8; 10]` / `[u8; 11]`, `data` is `Option<&mut [u8]>`.

## Defect and what happens to it in Rust
The copy writes strlen+1 = 11 bytes into a 10-byte stack buffer: an off-by-one stack overflow (CWE-121/193). Natively the extra NUL lands in alignment padding of the alloca area, nothing visible happens, and `AAAAAAAAAA` is printed (exit 0).
In Rust `data[10] = source[10]` fails the bounds check (`index out of bounds: the len is 10 but the index is 10`) and panics before writing.

**Neutralized in Rust: yes.** The byte-wise copy loop indexes a 10-byte slice; the 11th store panics on the bounds check instead of writing past the buffer.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011d9` | 0x001011d9 | test_logic | `bad` |
| `FUN_001012cf` | 0x001012cf | main | `main` |
| `FUN_0010131e` | 0x0010131e | support_io | `io::print_line` |
| `FUN_00101340` | 0x00101340 | support_io | `io::print_wline` |
| `FUN_00101371` | 0x00101371 | support_io | `io::print_int_line` |
| `FUN_00101398` | 0x00101398 | support_io | `io::print_short_line` |
| `FUN_001013c3` | 0x001013c3 | support_io | `io::print_float_line` |
| `FUN_001013fa` | 0x001013fa | support_io | `io::print_long_line` |
| `FUN_00101424` | 0x00101424 | support_io | `io::print_long_long_line` |
| `FUN_0010144e` | 0x0010144e | support_io | `io::print_size_t_line` |
| `FUN_00101478` | 0x00101478 | support_io | `io::print_hex_char_line` |
| `FUN_001014a2` | 0x001014a2 | support_io | `io::print_wchar_line` |
| `FUN_001014d8` | 0x001014d8 | support_io | `io::print_unsigned_line` |
| `FUN_001014ff` | 0x001014ff | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101529` | 0x00101529 | support_io | `io::print_double_line` |
| `FUN_00101556` | 0x00101556 | support_io | `io::print_struct_line` |
| `FUN_00101588` | 0x00101588 | support_io | `io::print_bytes_line` |
| `FUN_001015ea` | 0x001015ea | support_util | `io::decode_hex_chars` |
| `FUN_001016ca` | 0x001016ca | support_util | `io::decode_hex_wchars` |
| `FUN_00101785` | 0x00101785 | support_util | `io::global_returns_true` |
| `FUN_00101790` | 0x00101790 | support_util | `io::global_returns_false` |
| `FUN_0010179b` | 0x0010179b | support_util | `io::global_returns_true_or_false` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_01` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_02` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_03` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_04` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_05` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_06` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_07` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_08` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_09` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_10` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_11` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_12` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_13` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_14` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_15` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_16` |
| `FUN_00101829` | 0x00101829 | empty_stub | `io::empty_17` |
| `FUN_00101830` | 0x00101830 | empty_stub | `io::empty_18` |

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
- alloca sizes 10/11 are inferred from GCC's size-rounding constants, not stated directly.
- If the guard were false, the original would use an uninitialised pointer; the port panics on `expect` (unreachable: the global is a constant 5).
- The second alloca block (11 bytes) is never used; it is kept as `_good_buffer`.

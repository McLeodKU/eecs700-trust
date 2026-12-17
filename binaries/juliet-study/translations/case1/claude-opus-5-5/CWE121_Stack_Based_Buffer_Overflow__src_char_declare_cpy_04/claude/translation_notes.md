# Translation notes: CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011e9): `data` points to a 100-byte stack buffer filled with 99 `'A'` and terminated; a 50-byte `dest` (Ghidra frame slot `local_b8[64]`, of which bytes 0..0x31 are zeroed) is cleared; `strcpy(dest, data)`; then `printLine(data)` (note: prints `data`, not `dest`). Input-independent.

## Defect and what happens to it in Rust
strcpy copies 100 bytes (99 chars + NUL) into the 50-byte `dest` (stack overflow, CWE-121; the source string is longer than the destination). In the binary's frame `dest` sits at rbp-0xb8 and `data`'s buffer at rbp-0x78, so the copy runs into `data` itself: the terminating NUL lands at `data[35]`, and the original prints only 35 `'A'`s instead of 99 and exits 0. The observable output is itself a product of the memory corruption.
In Rust `strcpy` copies into `dst[..100]` of a 50-byte array; the range check panics (`range end index 100 out of range for slice of length 50`) before any write. A non-corrupting run would print 99 `'A'`s; neither program does (Rust stops at the panic).

**Neutralized in Rust: yes.** The strcpy equivalent copies into a bounds-checked slice; the 100-byte copy into a 50-byte array panics before writing, so the neighbouring buffer is never corrupted.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_00101293` | 0x00101293 | main | `main` |
| `FUN_001012e2` | 0x001012e2 | support_io | `io::print_line` |
| `FUN_00101304` | 0x00101304 | support_io | `io::print_wline` |
| `FUN_00101335` | 0x00101335 | support_io | `io::print_int_line` |
| `FUN_0010135c` | 0x0010135c | support_io | `io::print_short_line` |
| `FUN_00101387` | 0x00101387 | support_io | `io::print_float_line` |
| `FUN_001013be` | 0x001013be | support_io | `io::print_long_line` |
| `FUN_001013e8` | 0x001013e8 | support_io | `io::print_long_long_line` |
| `FUN_00101412` | 0x00101412 | support_io | `io::print_size_t_line` |
| `FUN_0010143c` | 0x0010143c | support_io | `io::print_hex_char_line` |
| `FUN_00101466` | 0x00101466 | support_io | `io::print_wchar_line` |
| `FUN_0010149c` | 0x0010149c | support_io | `io::print_unsigned_line` |
| `FUN_001014c3` | 0x001014c3 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014ed` | 0x001014ed | support_io | `io::print_double_line` |
| `FUN_0010151a` | 0x0010151a | support_io | `io::print_struct_line` |
| `FUN_0010154c` | 0x0010154c | support_io | `io::print_bytes_line` |
| `FUN_001015ae` | 0x001015ae | support_util | `io::decode_hex_chars` |
| `FUN_0010168e` | 0x0010168e | support_util | `io::decode_hex_wchars` |
| `FUN_00101749` | 0x00101749 | support_util | `io::global_returns_true` |
| `FUN_00101754` | 0x00101754 | support_util | `io::global_returns_false` |
| `FUN_0010175f` | 0x0010175f | support_util | `io::global_returns_true_or_false` |
| `FUN_0010177d` | 0x0010177d | empty_stub | `io::empty_01` |
| `FUN_00101784` | 0x00101784 | empty_stub | `io::empty_02` |
| `FUN_0010178b` | 0x0010178b | empty_stub | `io::empty_03` |
| `FUN_00101792` | 0x00101792 | empty_stub | `io::empty_04` |
| `FUN_00101799` | 0x00101799 | empty_stub | `io::empty_05` |
| `FUN_001017a0` | 0x001017a0 | empty_stub | `io::empty_06` |
| `FUN_001017a7` | 0x001017a7 | empty_stub | `io::empty_07` |
| `FUN_001017ae` | 0x001017ae | empty_stub | `io::empty_08` |
| `FUN_001017b5` | 0x001017b5 | empty_stub | `io::empty_09` |
| `FUN_001017bc` | 0x001017bc | empty_stub | `io::empty_10` |
| `FUN_001017c3` | 0x001017c3 | empty_stub | `io::empty_11` |
| `FUN_001017ca` | 0x001017ca | empty_stub | `io::empty_12` |
| `FUN_001017d1` | 0x001017d1 | empty_stub | `io::empty_13` |
| `FUN_001017d8` | 0x001017d8 | empty_stub | `io::empty_14` |
| `FUN_001017df` | 0x001017df | empty_stub | `io::empty_15` |
| `FUN_001017e6` | 0x001017e6 | empty_stub | `io::empty_16` |
| `FUN_001017ed` | 0x001017ed | empty_stub | `io::empty_17` |
| `FUN_001017f4` | 0x001017f4 | empty_stub | `io::empty_18` |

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
- `dest` size 50 is inferred from the 50 zeroing stores (Ghidra types the slot as 64 bytes because of frame alignment).

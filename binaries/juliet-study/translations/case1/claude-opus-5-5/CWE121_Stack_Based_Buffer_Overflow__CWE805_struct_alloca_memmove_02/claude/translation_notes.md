# Translation notes: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011d9) makes two alloca blocks and uses the first as `data`; a local array of 100 two-int structs (`local_348[200]` ints, 800 bytes) is zeroed field by field; `memmove(data, source, 800)`; `printStructLine(&data[0])` prints `0 -- 0`. Input-independent.
The alloca sizes come from the disassembly via Ghidra MCP: size constants 0x198 and 0x328 in GCC's `(n + 8 + 15) / 16 * 16` pattern give n = 0x190 (400 bytes = 50 structs) for `data` and 0x320 (800 bytes) for the unused second block. In Rust: `[TwoInts; 50]`, `[TwoInts; 100]`, and memmove becomes a `copy_from_slice` of 100 structs.

## Defect and what happens to it in Rust
memmove copies 800 bytes into a 400-byte stack block (CWE-121/805, size taken from the source rather than the destination). Natively the extra 400 bytes run into neighbouring stack memory (the second alloca block / the frame's own zeroed source array, which is overwritten with the same zeros), so no crash or visible effect happens: `0 -- 0` is printed and it exits 0.
In Rust `data[..100]` on a 50-element slice fails the range check and panics (`range end index 100 out of range for slice of length 50`) before copying.

**Neutralized in Rust: yes.** The memmove becomes a bounds-checked slice copy; the 100-struct destination range on a 50-struct buffer panics before any write.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011d9` | 0x001011d9 | test_logic | `bad` |
| `FUN_001012b6` | 0x001012b6 | main | `main` |
| `FUN_00101305` | 0x00101305 | support_io | `io::print_line` |
| `FUN_00101327` | 0x00101327 | support_io | `io::print_wline` |
| `FUN_00101358` | 0x00101358 | support_io | `io::print_int_line` |
| `FUN_0010137f` | 0x0010137f | support_io | `io::print_short_line` |
| `FUN_001013aa` | 0x001013aa | support_io | `io::print_float_line` |
| `FUN_001013e1` | 0x001013e1 | support_io | `io::print_long_line` |
| `FUN_0010140b` | 0x0010140b | support_io | `io::print_long_long_line` |
| `FUN_00101435` | 0x00101435 | support_io | `io::print_size_t_line` |
| `FUN_0010145f` | 0x0010145f | support_io | `io::print_hex_char_line` |
| `FUN_00101489` | 0x00101489 | support_io | `io::print_wchar_line` |
| `FUN_001014bf` | 0x001014bf | support_io | `io::print_unsigned_line` |
| `FUN_001014e6` | 0x001014e6 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101510` | 0x00101510 | support_io | `io::print_double_line` |
| `FUN_0010153d` | 0x0010153d | support_io | `io::print_struct_line` |
| `FUN_0010156f` | 0x0010156f | support_io | `io::print_bytes_line` |
| `FUN_001015d1` | 0x001015d1 | support_util | `io::decode_hex_chars` |
| `FUN_001016b1` | 0x001016b1 | support_util | `io::decode_hex_wchars` |
| `FUN_0010176c` | 0x0010176c | support_util | `io::global_returns_true` |
| `FUN_00101777` | 0x00101777 | support_util | `io::global_returns_false` |
| `FUN_00101782` | 0x00101782 | support_util | `io::global_returns_true_or_false` |
| `FUN_001017a0` | 0x001017a0 | empty_stub | `io::empty_01` |
| `FUN_001017a7` | 0x001017a7 | empty_stub | `io::empty_02` |
| `FUN_001017ae` | 0x001017ae | empty_stub | `io::empty_03` |
| `FUN_001017b5` | 0x001017b5 | empty_stub | `io::empty_04` |
| `FUN_001017bc` | 0x001017bc | empty_stub | `io::empty_05` |
| `FUN_001017c3` | 0x001017c3 | empty_stub | `io::empty_06` |
| `FUN_001017ca` | 0x001017ca | empty_stub | `io::empty_07` |
| `FUN_001017d1` | 0x001017d1 | empty_stub | `io::empty_08` |
| `FUN_001017d8` | 0x001017d8 | empty_stub | `io::empty_09` |
| `FUN_001017df` | 0x001017df | empty_stub | `io::empty_10` |
| `FUN_001017e6` | 0x001017e6 | empty_stub | `io::empty_11` |
| `FUN_001017ed` | 0x001017ed | empty_stub | `io::empty_12` |
| `FUN_001017f4` | 0x001017f4 | empty_stub | `io::empty_13` |
| `FUN_001017fb` | 0x001017fb | empty_stub | `io::empty_14` |
| `FUN_00101802` | 0x00101802 | empty_stub | `io::empty_15` |
| `FUN_00101809` | 0x00101809 | empty_stub | `io::empty_16` |
| `FUN_00101810` | 0x00101810 | empty_stub | `io::empty_17` |
| `FUN_00101817` | 0x00101817 | empty_stub | `io::empty_18` |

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
- alloca sizes are inferred from GCC's rounding constants.
- `TwoInts` (two i32 fields, printed as `%d -- %d`) is inferred from the support function's two-int read and the 8-byte stride of the zeroing loop.

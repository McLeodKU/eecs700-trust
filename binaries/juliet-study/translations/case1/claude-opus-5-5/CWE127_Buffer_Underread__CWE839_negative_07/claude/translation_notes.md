# Translation notes: CWE127_Buffer_Underread__CWE839_negative_07

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011c9): Ghidra's decompiler output is badly simplified here ("Removing unreachable block", it shows only `printIntLine(uStack_4c)` under the guard), so the port follows the function's disassembly, fetched via Ghidra MCP: `data = -1`; if the `.data` int at 0x00104060 equals 5 (read via MCP: 5) then `data = -5`; if it equals 5 again, a 10-int (40-byte) stack array at rbp-0x30 is zeroed and, if `data <= 9`, `printIntLine(buffer[data])`; otherwise `printLine("ERROR: Array index is too big.")` (string at 0x00102008, read via MCP). Input-independent.

## Defect and what happens to it in Rust
Only the upper bound is checked, so `buffer[-5]` reads 4 bytes 20 bytes below the array (rbp-0x44, below the stack pointer): a stack buffer under-read (CWE-127/839). Natively it reads stale stack contents (observed `0` in every run) and exits 0.
In Rust `buffer[data as usize]` with `-5 as usize` = 2^64-5 fails the bounds check and panics (`index out of bounds: the len is 10 but the index is 18446744073709551611`).

**Neutralized in Rust: yes.** The negative index becomes an out-of-range usize and safe indexing panics; no memory outside the array is read.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011c9` | 0x001011c9 | test_logic | `bad` |
| `FUN_00101230` | 0x00101230 | main | `main` |
| `FUN_0010127f` | 0x0010127f | support_io | `io::print_line` |
| `FUN_001012a1` | 0x001012a1 | support_io | `io::print_wline` |
| `FUN_001012d2` | 0x001012d2 | support_io | `io::print_int_line` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_short_line` |
| `FUN_00101324` | 0x00101324 | support_io | `io::print_float_line` |
| `FUN_0010135b` | 0x0010135b | support_io | `io::print_long_line` |
| `FUN_00101385` | 0x00101385 | support_io | `io::print_long_long_line` |
| `FUN_001013af` | 0x001013af | support_io | `io::print_size_t_line` |
| `FUN_001013d9` | 0x001013d9 | support_io | `io::print_hex_char_line` |
| `FUN_00101403` | 0x00101403 | support_io | `io::print_wchar_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_unsigned_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010148a` | 0x0010148a | support_io | `io::print_double_line` |
| `FUN_001014b7` | 0x001014b7 | support_io | `io::print_struct_line` |
| `FUN_001014e9` | 0x001014e9 | support_io | `io::print_bytes_line` |
| `FUN_0010154b` | 0x0010154b | support_util | `io::decode_hex_chars` |
| `FUN_0010162b` | 0x0010162b | support_util | `io::decode_hex_wchars` |
| `FUN_001016e6` | 0x001016e6 | support_util | `io::global_returns_true` |
| `FUN_001016f1` | 0x001016f1 | support_util | `io::global_returns_false` |
| `FUN_001016fc` | 0x001016fc | support_util | `io::global_returns_true_or_false` |
| `FUN_0010171a` | 0x0010171a | empty_stub | `io::empty_01` |
| `FUN_00101721` | 0x00101721 | empty_stub | `io::empty_02` |
| `FUN_00101728` | 0x00101728 | empty_stub | `io::empty_03` |
| `FUN_0010172f` | 0x0010172f | empty_stub | `io::empty_04` |
| `FUN_00101736` | 0x00101736 | empty_stub | `io::empty_05` |
| `FUN_0010173d` | 0x0010173d | empty_stub | `io::empty_06` |
| `FUN_00101744` | 0x00101744 | empty_stub | `io::empty_07` |
| `FUN_0010174b` | 0x0010174b | empty_stub | `io::empty_08` |
| `FUN_00101752` | 0x00101752 | empty_stub | `io::empty_09` |
| `FUN_00101759` | 0x00101759 | empty_stub | `io::empty_10` |
| `FUN_00101760` | 0x00101760 | empty_stub | `io::empty_11` |
| `FUN_00101767` | 0x00101767 | empty_stub | `io::empty_12` |
| `FUN_0010176e` | 0x0010176e | empty_stub | `io::empty_13` |
| `FUN_00101775` | 0x00101775 | empty_stub | `io::empty_14` |
| `FUN_0010177c` | 0x0010177c | empty_stub | `io::empty_15` |
| `FUN_00101783` | 0x00101783 | empty_stub | `io::empty_16` |
| `FUN_0010178a` | 0x0010178a | empty_stub | `io::empty_17` |
| `FUN_00101791` | 0x00101791 | empty_stub | `io::empty_18` |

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
- Significant difference from Ghidra's decompilation: the decompiler removed the `data <= 9` branch and the array; the translation follows the disassembly instead. The value printed by the original is stale stack memory and is not guaranteed to be 0.

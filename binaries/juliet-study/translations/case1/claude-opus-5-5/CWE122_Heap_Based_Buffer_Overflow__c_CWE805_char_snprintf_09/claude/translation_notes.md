# Translation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_00101219): `data = malloc(0x32)` (50 bytes; `exit(-1)` on NULL), `data[0] = 0`, a local `char source[100]` is filled with 99 `'C'` and terminated, then `snprintf(data, 100, "%s", source)`, `printLine(data)`, `free(data)`. Input-independent.
In Rust `data` is a 50-byte `Vec<u8>`; `snprintf_str` reproduces `snprintf(dst, n, "%s", src)` (copy min(strlen, n-1) bytes, NUL-terminate) on the real destination slice while honouring the caller-supplied size `n`, exactly as the C call trusts `n`.

## Defect and what happens to it in Rust
snprintf is told the destination holds 100 bytes but it holds 50, so it writes 99 `'C'` + NUL = 100 bytes: a 50-byte heap overflow (CWE-122/805). Natively glibc does not notice (the write lands in the chunk's slack and the following free/top chunk) and the program prints the 99 C's and exits 0.
In Rust the copy is `dst[..99]` on a 50-byte slice; the range check panics (`range end index 99 out of range for slice of length 50`) before writing.

**Neutralized in Rust: yes.** The size passed to the snprintf equivalent is still trusted, but the copy is into a bounds-checked slice of the real 50-byte allocation, so it panics instead of overflowing.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_001012b2` | 0x001012b2 | main | `main` |
| `FUN_00101301` | 0x00101301 | support_io | `io::print_line` |
| `FUN_00101323` | 0x00101323 | support_io | `io::print_wline` |
| `FUN_00101354` | 0x00101354 | support_io | `io::print_int_line` |
| `FUN_0010137b` | 0x0010137b | support_io | `io::print_short_line` |
| `FUN_001013a6` | 0x001013a6 | support_io | `io::print_float_line` |
| `FUN_001013dd` | 0x001013dd | support_io | `io::print_long_line` |
| `FUN_00101407` | 0x00101407 | support_io | `io::print_long_long_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_size_t_line` |
| `FUN_0010145b` | 0x0010145b | support_io | `io::print_hex_char_line` |
| `FUN_00101485` | 0x00101485 | support_io | `io::print_wchar_line` |
| `FUN_001014bb` | 0x001014bb | support_io | `io::print_unsigned_line` |
| `FUN_001014e2` | 0x001014e2 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010150c` | 0x0010150c | support_io | `io::print_double_line` |
| `FUN_00101539` | 0x00101539 | support_io | `io::print_struct_line` |
| `FUN_0010156b` | 0x0010156b | support_io | `io::print_bytes_line` |
| `FUN_001015cd` | 0x001015cd | support_util | `io::decode_hex_chars` |
| `FUN_001016ad` | 0x001016ad | support_util | `io::decode_hex_wchars` |
| `FUN_00101768` | 0x00101768 | support_util | `io::global_returns_true` |
| `FUN_00101773` | 0x00101773 | support_util | `io::global_returns_false` |
| `FUN_0010177e` | 0x0010177e | support_util | `io::global_returns_true_or_false` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_01` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_02` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_03` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_04` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_05` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_06` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_07` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_08` |
| `FUN_001017d4` | 0x001017d4 | empty_stub | `io::empty_09` |
| `FUN_001017db` | 0x001017db | empty_stub | `io::empty_10` |
| `FUN_001017e2` | 0x001017e2 | empty_stub | `io::empty_11` |
| `FUN_001017e9` | 0x001017e9 | empty_stub | `io::empty_12` |
| `FUN_001017f0` | 0x001017f0 | empty_stub | `io::empty_13` |
| `FUN_001017f7` | 0x001017f7 | empty_stub | `io::empty_14` |
| `FUN_001017fe` | 0x001017fe | empty_stub | `io::empty_15` |
| `FUN_00101805` | 0x00101805 | empty_stub | `io::empty_16` |
| `FUN_0010180c` | 0x0010180c | empty_stub | `io::empty_17` |
| `FUN_00101813` | 0x00101813 | empty_stub | `io::empty_18` |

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
- `snprintf`'s return value is unused in the binary; the helper's return value is likewise ignored.

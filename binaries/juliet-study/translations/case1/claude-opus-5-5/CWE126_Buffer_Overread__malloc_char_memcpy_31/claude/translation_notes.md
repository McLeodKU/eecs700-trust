# Translation notes: CWE126_Buffer_Overread__malloc_char_memcpy_31

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_00101229): `data = malloc(0x32)` (50 bytes; `exit(-1)` on NULL), filled with 49 `'A'` and terminated at index 49; the pointer is copied to `local_18` and back to `local_20` (dataCopy/data); a local `char dest[100]` is filled with 99 `'C'` and terminated; `memcpy(dest, data, strlen(dest))` (99 bytes); `dest[99] = 0`; `printLine(dest)`; `free(data)`. Input-independent.
In Rust `data` is a 50-byte `Vec<u8>` moved through `data_copy`, and memcpy is `dest[..n].copy_from_slice(&data[..n])`.

## Defect and what happens to it in Rust
The copy length is the destination's string length (99), not the source size (50), so memcpy reads 49 bytes past the heap block (buffer over-read, CWE-126). Natively it silently copies heap metadata/garbage; because `data[49]` is NUL, `puts` prints only the 49 `'A'`s, and the program exits 0.
In Rust `&data[..99]` on a 50-byte Vec fails the range check and panics (`range end index 99 out of range for slice of length 50`) before reading.

**Neutralized in Rust: yes.** The source slice of the copy is bounds-checked against the 50-byte Vec; the 99-byte read panics instead of reading past the allocation.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101229` | 0x00101229 | test_logic | `bad` |
| `FUN_001012e4` | 0x001012e4 | main | `main` |
| `FUN_00101333` | 0x00101333 | support_io | `io::print_line` |
| `FUN_00101355` | 0x00101355 | support_io | `io::print_wline` |
| `FUN_00101386` | 0x00101386 | support_io | `io::print_int_line` |
| `FUN_001013ad` | 0x001013ad | support_io | `io::print_short_line` |
| `FUN_001013d8` | 0x001013d8 | support_io | `io::print_float_line` |
| `FUN_0010140f` | 0x0010140f | support_io | `io::print_long_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_long_long_line` |
| `FUN_00101463` | 0x00101463 | support_io | `io::print_size_t_line` |
| `FUN_0010148d` | 0x0010148d | support_io | `io::print_hex_char_line` |
| `FUN_001014b7` | 0x001014b7 | support_io | `io::print_wchar_line` |
| `FUN_001014ed` | 0x001014ed | support_io | `io::print_unsigned_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010153e` | 0x0010153e | support_io | `io::print_double_line` |
| `FUN_0010156b` | 0x0010156b | support_io | `io::print_struct_line` |
| `FUN_0010159d` | 0x0010159d | support_io | `io::print_bytes_line` |
| `FUN_001015ff` | 0x001015ff | support_util | `io::decode_hex_chars` |
| `FUN_001016df` | 0x001016df | support_util | `io::decode_hex_wchars` |
| `FUN_0010179a` | 0x0010179a | support_util | `io::global_returns_true` |
| `FUN_001017a5` | 0x001017a5 | support_util | `io::global_returns_false` |
| `FUN_001017b0` | 0x001017b0 | support_util | `io::global_returns_true_or_false` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_01` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_02` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_03` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_04` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_05` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_06` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_07` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_08` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_09` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_10` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_11` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_12` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_13` |
| `FUN_00101829` | 0x00101829 | empty_stub | `io::empty_14` |
| `FUN_00101830` | 0x00101830 | empty_stub | `io::empty_15` |
| `FUN_00101837` | 0x00101837 | empty_stub | `io::empty_16` |
| `FUN_0010183e` | 0x0010183e | empty_stub | `io::empty_17` |
| `FUN_00101845` | 0x00101845 | empty_stub | `io::empty_18` |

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


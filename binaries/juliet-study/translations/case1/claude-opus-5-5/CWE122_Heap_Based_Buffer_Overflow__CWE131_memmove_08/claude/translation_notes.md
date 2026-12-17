# Translation notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 42 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_0010121f) starts with `data = NULL`; if `FUN_00101209()` (constant 1) is non-zero it does `data = malloc(10)` (`exit(-1)` on NULL). It zeroes a 40-byte local `int[10]`, `memmove(data, source, 0x28)`, prints `data[0]` with `%d` and frees `data`. Input-independent. `FUN_00101214` (constant 0) has no callers.
In Rust `data` is `Option<Vec<u8>>` (10 bytes), the source is the byte image of `[i32; 10]`, and memmove is a `copy_from_slice` of 0x28 bytes.

## Defect and what happens to it in Rust
memmove copies 40 bytes into a 10-byte heap block: a 30-byte heap overflow (CWE-122/131, allocation size missing sizeof(int)). Natively it completes silently and prints `0` (glibc's 24-byte usable chunk plus the next chunk header/top absorb the write); no crash observed.
In Rust, `dst[..0x28]` on a 10-byte Vec fails the slice range check and panics (`range end index 40 out of range for slice of length 10`) before copying anything.

**Neutralized in Rust: yes.** The memmove becomes a bounds-checked slice copy; the 40-byte destination range on a 10-byte Vec panics before any byte is written.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101209` | 0x00101209 | test_util | `static_returns_true` |
| `FUN_00101214` | 0x00101214 | test_util | `static_returns_false` |
| `FUN_0010121f` | 0x0010121f | test_logic | `bad` |
| `FUN_001012a1` | 0x001012a1 | main | `main` |
| `FUN_001012f0` | 0x001012f0 | support_io | `io::print_line` |
| `FUN_00101312` | 0x00101312 | support_io | `io::print_wline` |
| `FUN_00101343` | 0x00101343 | support_io | `io::print_int_line` |
| `FUN_0010136a` | 0x0010136a | support_io | `io::print_short_line` |
| `FUN_00101395` | 0x00101395 | support_io | `io::print_float_line` |
| `FUN_001013cc` | 0x001013cc | support_io | `io::print_long_line` |
| `FUN_001013f6` | 0x001013f6 | support_io | `io::print_long_long_line` |
| `FUN_00101420` | 0x00101420 | support_io | `io::print_size_t_line` |
| `FUN_0010144a` | 0x0010144a | support_io | `io::print_hex_char_line` |
| `FUN_00101474` | 0x00101474 | support_io | `io::print_wchar_line` |
| `FUN_001014aa` | 0x001014aa | support_io | `io::print_unsigned_line` |
| `FUN_001014d1` | 0x001014d1 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014fb` | 0x001014fb | support_io | `io::print_double_line` |
| `FUN_00101528` | 0x00101528 | support_io | `io::print_struct_line` |
| `FUN_0010155a` | 0x0010155a | support_io | `io::print_bytes_line` |
| `FUN_001015bc` | 0x001015bc | support_util | `io::decode_hex_chars` |
| `FUN_0010169c` | 0x0010169c | support_util | `io::decode_hex_wchars` |
| `FUN_00101757` | 0x00101757 | support_util | `io::global_returns_true` |
| `FUN_00101762` | 0x00101762 | support_util | `io::global_returns_false` |
| `FUN_0010176d` | 0x0010176d | support_util | `io::global_returns_true_or_false` |
| `FUN_0010178b` | 0x0010178b | empty_stub | `io::empty_01` |
| `FUN_00101792` | 0x00101792 | empty_stub | `io::empty_02` |
| `FUN_00101799` | 0x00101799 | empty_stub | `io::empty_03` |
| `FUN_001017a0` | 0x001017a0 | empty_stub | `io::empty_04` |
| `FUN_001017a7` | 0x001017a7 | empty_stub | `io::empty_05` |
| `FUN_001017ae` | 0x001017ae | empty_stub | `io::empty_06` |
| `FUN_001017b5` | 0x001017b5 | empty_stub | `io::empty_07` |
| `FUN_001017bc` | 0x001017bc | empty_stub | `io::empty_08` |
| `FUN_001017c3` | 0x001017c3 | empty_stub | `io::empty_09` |
| `FUN_001017ca` | 0x001017ca | empty_stub | `io::empty_10` |
| `FUN_001017d1` | 0x001017d1 | empty_stub | `io::empty_11` |
| `FUN_001017d8` | 0x001017d8 | empty_stub | `io::empty_12` |
| `FUN_001017df` | 0x001017df | empty_stub | `io::empty_13` |
| `FUN_001017e6` | 0x001017e6 | empty_stub | `io::empty_14` |
| `FUN_001017ed` | 0x001017ed | empty_stub | `io::empty_15` |
| `FUN_001017f4` | 0x001017f4 | empty_stub | `io::empty_16` |
| `FUN_001017fb` | 0x001017fb | empty_stub | `io::empty_17` |
| `FUN_00101802` | 0x00101802 | empty_stub | `io::empty_18` |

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
- The `data == NULL` path (predicate false) cannot occur since FUN_00101209 always returns 1; in the port it would panic on `expect`, where the original would fault in memmove.

# Translation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_00101219): `data = NULL`; if the global int `DAT_00104088` equals 5 (read via Ghidra MCP: `.data` value 5, never written by application code) then `data = malloc(10)` (`exit(-1)` on NULL); a local `char source[11] = "AAAAAAAAAA"`; `memmove(data, source, strlen(source) + 1)`; `printLine(data)`; `free(data)`. Input-independent.
In Rust the global is `static STATIC_FIVE: i32 = 5` (never mutated, so a plain static), `data` is `Option<Vec<u8>>`.

## Defect and what happens to it in Rust
memmove copies strlen+1 = 11 bytes into a 10-byte heap block (off-by-one heap overflow, CWE-122/193). Natively the extra NUL lands in malloc's chunk slack (10 bytes requested, 24 usable), nothing is detected, `AAAAAAAAAA` is printed and the program exits 0.
In Rust `dst[..11]` on a 10-byte Vec fails the range check and panics (`range end index 11 out of range for slice of length 10`) before copying.

**Neutralized in Rust: yes.** The memmove becomes a bounds-checked slice copy; the 11-byte destination range on a 10-byte Vec panics before any byte is written.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_001012a6` | 0x001012a6 | main | `main` |
| `FUN_001012f5` | 0x001012f5 | support_io | `io::print_line` |
| `FUN_00101317` | 0x00101317 | support_io | `io::print_wline` |
| `FUN_00101348` | 0x00101348 | support_io | `io::print_int_line` |
| `FUN_0010136f` | 0x0010136f | support_io | `io::print_short_line` |
| `FUN_0010139a` | 0x0010139a | support_io | `io::print_float_line` |
| `FUN_001013d1` | 0x001013d1 | support_io | `io::print_long_line` |
| `FUN_001013fb` | 0x001013fb | support_io | `io::print_long_long_line` |
| `FUN_00101425` | 0x00101425 | support_io | `io::print_size_t_line` |
| `FUN_0010144f` | 0x0010144f | support_io | `io::print_hex_char_line` |
| `FUN_00101479` | 0x00101479 | support_io | `io::print_wchar_line` |
| `FUN_001014af` | 0x001014af | support_io | `io::print_unsigned_line` |
| `FUN_001014d6` | 0x001014d6 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101500` | 0x00101500 | support_io | `io::print_double_line` |
| `FUN_0010152d` | 0x0010152d | support_io | `io::print_struct_line` |
| `FUN_0010155f` | 0x0010155f | support_io | `io::print_bytes_line` |
| `FUN_001015c1` | 0x001015c1 | support_util | `io::decode_hex_chars` |
| `FUN_001016a1` | 0x001016a1 | support_util | `io::decode_hex_wchars` |
| `FUN_0010175c` | 0x0010175c | support_util | `io::global_returns_true` |
| `FUN_00101767` | 0x00101767 | support_util | `io::global_returns_false` |
| `FUN_00101772` | 0x00101772 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101790` | 0x00101790 | empty_stub | `io::empty_01` |
| `FUN_00101797` | 0x00101797 | empty_stub | `io::empty_02` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_03` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_04` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_05` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_06` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_07` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_08` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_09` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_10` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_11` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_12` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_13` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_14` |
| `FUN_001017f2` | 0x001017f2 | empty_stub | `io::empty_15` |
| `FUN_001017f9` | 0x001017f9 | empty_stub | `io::empty_16` |
| `FUN_00101800` | 0x00101800 | empty_stub | `io::empty_17` |
| `FUN_00101807` | 0x00101807 | empty_stub | `io::empty_18` |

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
- If the global were not 5, `data` would stay NULL and memmove would fault; the port panics on `expect` (unreachable).

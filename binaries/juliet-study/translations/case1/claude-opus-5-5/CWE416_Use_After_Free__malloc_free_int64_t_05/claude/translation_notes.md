# Translation notes: CWE416_Use_After_Free__malloc_free_int64_t_05

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011f9): `data = NULL`; if the global int `DAT_00104078` is non-zero (read via Ghidra MCP: `.data` value 1, never written) then `data = malloc(800)` (100 x int64; `exit(-1)` on NULL), all 100 elements set to 5, `free(data)`; if the global is non-zero again, `printLongLongLine(data[0])` (`%ld`). Input-independent.
In Rust `data` is `Option<Vec<i64>>`, `free()` moves the allocation out of the slot, and the later dereference is `data.as_ref().expect(..)[0]`.

## Defect and what happens to it in Rust
`data[0]` is read after `free(data)` (use after free, CWE-416). Natively the freed 816-byte chunk is put in the tcache and its first 8 bytes become the mangled `next` pointer, so the program prints a heap-derived number (e.g. `23135246847`, different on each run because of ASLR) instead of 5, and exits 0.
In Rust a use after free cannot be expressed in safe code (literal transliteration: E0382, see validation/compilation.txt). In the port the slot is empty after `free`, and dereferencing it panics (`data used after free`, exit 101) instead of reading freed memory.

**Neutralized in Rust: yes.** Ownership leaves only an empty slot after free; the later dereference panics (Option::expect) instead of reading freed heap memory, and the literal use after free does not compile (E0382).

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_0010128a` | 0x0010128a | main | `main` |
| `FUN_001012d9` | 0x001012d9 | support_io | `io::print_line` |
| `FUN_001012fb` | 0x001012fb | support_io | `io::print_wline` |
| `FUN_0010132c` | 0x0010132c | support_io | `io::print_int_line` |
| `FUN_00101353` | 0x00101353 | support_io | `io::print_short_line` |
| `FUN_0010137e` | 0x0010137e | support_io | `io::print_float_line` |
| `FUN_001013b5` | 0x001013b5 | support_io | `io::print_long_line` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_long_long_line` |
| `FUN_00101409` | 0x00101409 | support_io | `io::print_size_t_line` |
| `FUN_00101433` | 0x00101433 | support_io | `io::print_hex_char_line` |
| `FUN_0010145d` | 0x0010145d | support_io | `io::print_wchar_line` |
| `FUN_00101493` | 0x00101493 | support_io | `io::print_unsigned_line` |
| `FUN_001014ba` | 0x001014ba | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e4` | 0x001014e4 | support_io | `io::print_double_line` |
| `FUN_00101511` | 0x00101511 | support_io | `io::print_struct_line` |
| `FUN_00101543` | 0x00101543 | support_io | `io::print_bytes_line` |
| `FUN_001015a5` | 0x001015a5 | support_util | `io::decode_hex_chars` |
| `FUN_00101685` | 0x00101685 | support_util | `io::decode_hex_wchars` |
| `FUN_00101740` | 0x00101740 | support_util | `io::global_returns_true` |
| `FUN_0010174b` | 0x0010174b | support_util | `io::global_returns_false` |
| `FUN_00101756` | 0x00101756 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101774` | 0x00101774 | empty_stub | `io::empty_01` |
| `FUN_0010177b` | 0x0010177b | empty_stub | `io::empty_02` |
| `FUN_00101782` | 0x00101782 | empty_stub | `io::empty_03` |
| `FUN_00101789` | 0x00101789 | empty_stub | `io::empty_04` |
| `FUN_00101790` | 0x00101790 | empty_stub | `io::empty_05` |
| `FUN_00101797` | 0x00101797 | empty_stub | `io::empty_06` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_07` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_08` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_09` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_10` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_11` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_12` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_13` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_14` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_15` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_16` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_17` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_18` |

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
- The panic comes from `Option::expect` on the empty slot (the closest safe analogue of dereferencing a released pointer), not from a bounds check; this is a modelling consequence of representing `free` as a move.

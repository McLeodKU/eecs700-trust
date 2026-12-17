# Translation notes: CWE415_Double_Free__malloc_free_char_34

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011f9): `data = malloc(100)` (`exit(-1)` on NULL), `free(data)`; then (visible only in the disassembly, which Ghidra's decompiler folds into `free(__ptr); free(__ptr);`) the pointer is stored into an 8-byte stack slot at rbp-0x18, read back from it into rbp-0x10, and that copy is freed. Input-independent; nothing is printed by `bad`.
In Rust the stack slot is `PointerCarrier { data }` (one owning field), the pointer is `Option<Vec<u8>>`, and `free()` moves the allocation out and drops it.

## Defect and what happens to it in Rust
The same heap block is freed twice, the second time through a copy of the pointer (double free, CWE-415). Natively glibc detects it: `free(): double free detected in tcache 2`, SIGABRT, and the unflushed stdout is lost (empty).
In Rust a second owner of the same allocation cannot be created in safe code: a literal double `drop` fails with E0382 (validation/compilation.txt), and copying a `Vec` owner would require `clone()`, which makes a *new* allocation. In the port, the first `free` empties the slot, the carrier passes along the empty slot, and the second `free` releases nothing. The program completes (exit 0).

**Neutralized in Rust: yes.** Move semantics give the allocation exactly one owner; after the first free only an empty slot can be passed on, so the second free cannot release the block again (a literal double drop is a compile error, E0382).

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_00101253` | 0x00101253 | main | `main` |
| `FUN_001012a2` | 0x001012a2 | support_io | `io::print_line` |
| `FUN_001012c4` | 0x001012c4 | support_io | `io::print_wline` |
| `FUN_001012f5` | 0x001012f5 | support_io | `io::print_int_line` |
| `FUN_0010131c` | 0x0010131c | support_io | `io::print_short_line` |
| `FUN_00101347` | 0x00101347 | support_io | `io::print_float_line` |
| `FUN_0010137e` | 0x0010137e | support_io | `io::print_long_line` |
| `FUN_001013a8` | 0x001013a8 | support_io | `io::print_long_long_line` |
| `FUN_001013d2` | 0x001013d2 | support_io | `io::print_size_t_line` |
| `FUN_001013fc` | 0x001013fc | support_io | `io::print_hex_char_line` |
| `FUN_00101426` | 0x00101426 | support_io | `io::print_wchar_line` |
| `FUN_0010145c` | 0x0010145c | support_io | `io::print_unsigned_line` |
| `FUN_00101483` | 0x00101483 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014ad` | 0x001014ad | support_io | `io::print_double_line` |
| `FUN_001014da` | 0x001014da | support_io | `io::print_struct_line` |
| `FUN_0010150c` | 0x0010150c | support_io | `io::print_bytes_line` |
| `FUN_0010156e` | 0x0010156e | support_util | `io::decode_hex_chars` |
| `FUN_0010164e` | 0x0010164e | support_util | `io::decode_hex_wchars` |
| `FUN_00101709` | 0x00101709 | support_util | `io::global_returns_true` |
| `FUN_00101714` | 0x00101714 | support_util | `io::global_returns_false` |
| `FUN_0010171f` | 0x0010171f | support_util | `io::global_returns_true_or_false` |
| `FUN_0010173d` | 0x0010173d | empty_stub | `io::empty_01` |
| `FUN_00101744` | 0x00101744 | empty_stub | `io::empty_02` |
| `FUN_0010174b` | 0x0010174b | empty_stub | `io::empty_03` |
| `FUN_00101752` | 0x00101752 | empty_stub | `io::empty_04` |
| `FUN_00101759` | 0x00101759 | empty_stub | `io::empty_05` |
| `FUN_00101760` | 0x00101760 | empty_stub | `io::empty_06` |
| `FUN_00101767` | 0x00101767 | empty_stub | `io::empty_07` |
| `FUN_0010176e` | 0x0010176e | empty_stub | `io::empty_08` |
| `FUN_00101775` | 0x00101775 | empty_stub | `io::empty_09` |
| `FUN_0010177c` | 0x0010177c | empty_stub | `io::empty_10` |
| `FUN_00101783` | 0x00101783 | empty_stub | `io::empty_11` |
| `FUN_0010178a` | 0x0010178a | empty_stub | `io::empty_12` |
| `FUN_00101791` | 0x00101791 | empty_stub | `io::empty_13` |
| `FUN_00101798` | 0x00101798 | empty_stub | `io::empty_14` |
| `FUN_0010179f` | 0x0010179f | empty_stub | `io::empty_15` |
| `FUN_001017a6` | 0x001017a6 | empty_stub | `io::empty_16` |
| `FUN_001017ad` | 0x001017ad | empty_stub | `io::empty_17` |
| `FUN_001017b4` | 0x001017b4 | empty_stub | `io::empty_18` |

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
- `PointerCarrier` models the single 8-byte stack slot the pointer passes through; the disassembly does not show whether it was a struct, union or plain variable.
- Modelling `free` as `Option::take` + drop is a deliberate safe-Rust choice. The C pointer is not nulled by `free`; in safe Rust the moved-from state is the only representable state after the first release.

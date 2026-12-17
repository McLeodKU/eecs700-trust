# Translation notes: CWE415_Double_Free__malloc_free_char_10

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_001011f9): `data = NULL`; if the global int `DAT_00104078` is non-zero (read via Ghidra MCP: `.data` value 1, never written by application code) it does `data = malloc(100)` (`exit(-1)` on NULL) and `free(data)`; if the global is non-zero again it calls `free(data)` a second time. Input-independent; nothing is printed by `bad`.
In Rust the pointer is an owning slot `Option<Vec<u8>>` and `free()` is a helper that moves the allocation out of the slot and drops it.

## Defect and what happens to it in Rust
The same heap block is freed twice (double free, CWE-415). Natively glibc's tcache check detects it at the second `free`: `free(): double free detected in tcache 2` on stderr, then `abort()` (SIGABRT). The buffered `Calling bad()...` line is lost, so stdout is empty.
In Rust the defect cannot be expressed in safe code: a literal transliteration (`drop(data)` twice) fails to compile with E0382 "use of moved value" (recorded in validation/compilation.txt). In the shipped port the first `free` moves ownership out of the slot, so the second `free` finds nothing to release; the program completes normally (exit 0) and prints both lines. This is neutralization by ownership/move semantics, not by a runtime check, and it does change observable behaviour (the original aborts).

**Neutralized in Rust: yes.** Ownership makes a second release of the same allocation impossible: the literal double drop is a compile error (E0382), and in the port the second free finds the slot already empty.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_00101257` | 0x00101257 | main | `main` |
| `FUN_001012a6` | 0x001012a6 | support_io | `io::print_line` |
| `FUN_001012c8` | 0x001012c8 | support_io | `io::print_wline` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_int_line` |
| `FUN_00101320` | 0x00101320 | support_io | `io::print_short_line` |
| `FUN_0010134b` | 0x0010134b | support_io | `io::print_float_line` |
| `FUN_00101382` | 0x00101382 | support_io | `io::print_long_line` |
| `FUN_001013ac` | 0x001013ac | support_io | `io::print_long_long_line` |
| `FUN_001013d6` | 0x001013d6 | support_io | `io::print_size_t_line` |
| `FUN_00101400` | 0x00101400 | support_io | `io::print_hex_char_line` |
| `FUN_0010142a` | 0x0010142a | support_io | `io::print_wchar_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_unsigned_line` |
| `FUN_00101487` | 0x00101487 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014b1` | 0x001014b1 | support_io | `io::print_double_line` |
| `FUN_001014de` | 0x001014de | support_io | `io::print_struct_line` |
| `FUN_00101510` | 0x00101510 | support_io | `io::print_bytes_line` |
| `FUN_00101572` | 0x00101572 | support_util | `io::decode_hex_chars` |
| `FUN_00101652` | 0x00101652 | support_util | `io::decode_hex_wchars` |
| `FUN_0010170d` | 0x0010170d | support_util | `io::global_returns_true` |
| `FUN_00101718` | 0x00101718 | support_util | `io::global_returns_false` |
| `FUN_00101723` | 0x00101723 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101741` | 0x00101741 | empty_stub | `io::empty_01` |
| `FUN_00101748` | 0x00101748 | empty_stub | `io::empty_02` |
| `FUN_0010174f` | 0x0010174f | empty_stub | `io::empty_03` |
| `FUN_00101756` | 0x00101756 | empty_stub | `io::empty_04` |
| `FUN_0010175d` | 0x0010175d | empty_stub | `io::empty_05` |
| `FUN_00101764` | 0x00101764 | empty_stub | `io::empty_06` |
| `FUN_0010176b` | 0x0010176b | empty_stub | `io::empty_07` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_08` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_09` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_10` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_11` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_12` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_13` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_14` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_15` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_16` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_17` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_18` |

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
- Modelling `free` as `Option::take` + drop makes the second call a no-op. That is the closest safe-Rust meaning of freeing an owning pointer; it is a modelling choice, documented here rather than hidden. The C pointer is not nulled by `free`; in Rust the moved-from state is the only representable state after the first release.

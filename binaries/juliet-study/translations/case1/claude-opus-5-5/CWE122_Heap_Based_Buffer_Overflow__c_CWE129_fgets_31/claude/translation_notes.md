# Translation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31

## Approach
Ported from Ghidra's native decompilation (ghidra/decompiled.c) of all 40 application-defined
functions, with types inferred from the decompiled code (array sizes from stack-frame offsets and
the constants passed to libc). The crate has two modules: `src/main.rs` (test logic + `main`) and
`src/io.rs` (the 38-function support block shared by every binary in this study). No external crates.

## Program behaviour
`main` seeds `srand(time(NULL))`, prints `Calling bad()...`, calls `bad`, prints `Finished bad()`, returns 0.
`bad` (FUN_00101219): `data = -1`; `fgets(buf, 14, stdin)` into a 14-byte buffer, `data = atoi(buf)` (or `fgets() failed.`); `data` is copied to `local_14` and from there to `local_18` (dataCopy/data); `buffer = malloc(0x28)` (10 ints; `exit(-1)` on NULL) is zeroed element by element; if `data < 0` it prints `ERROR: Array index is negative.`, else stores 1 at `buffer[data]` and prints the 10 elements with `%d`; then `free(buffer)`.
In Rust the heap array is a `Vec<i32>` of length 10.

## Defect and what happens to it in Rust
Only `data >= 0` is checked before `buffer[data] = 1` on the 40-byte heap block (heap overflow, CWE-122/129). Natively, indices 10..10000 silently overwrite heap metadata / the top chunk and still exit 0 (glibc did not detect it at `free` for these inputs); 100000 and larger run past the heap mapping and SIGSEGV.
In Rust `buffer[data as usize] = 1` on the `Vec` is bounds-checked and panics (`index out of bounds: the len is 10 but the index is N`) for every `data >= 10`.

**Neutralized in Rust: yes.** Vec indexing is bounds-checked; every data >= 10 panics before writing, so the heap is never corrupted.

## `unsafe` blocks
- `io::seed_c_rand` / `io::global_returns_true_or_false`: FFI calls to libc `srand`/`rand` (std
  already links libc; no crate needed). They keep the PRNG used by the binary's
  `rand() % 2` helper identical to the original. They do not touch the defect.


## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_0010133d` | 0x0010133d | main | `main` |
| `FUN_0010138c` | 0x0010138c | support_io | `io::print_line` |
| `FUN_001013ae` | 0x001013ae | support_io | `io::print_wline` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_int_line` |
| `FUN_00101406` | 0x00101406 | support_io | `io::print_short_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_float_line` |
| `FUN_00101468` | 0x00101468 | support_io | `io::print_long_line` |
| `FUN_00101492` | 0x00101492 | support_io | `io::print_long_long_line` |
| `FUN_001014bc` | 0x001014bc | support_io | `io::print_size_t_line` |
| `FUN_001014e6` | 0x001014e6 | support_io | `io::print_hex_char_line` |
| `FUN_00101510` | 0x00101510 | support_io | `io::print_wchar_line` |
| `FUN_00101546` | 0x00101546 | support_io | `io::print_unsigned_line` |
| `FUN_0010156d` | 0x0010156d | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101597` | 0x00101597 | support_io | `io::print_double_line` |
| `FUN_001015c4` | 0x001015c4 | support_io | `io::print_struct_line` |
| `FUN_001015f6` | 0x001015f6 | support_io | `io::print_bytes_line` |
| `FUN_00101658` | 0x00101658 | support_util | `io::decode_hex_chars` |
| `FUN_00101738` | 0x00101738 | support_util | `io::decode_hex_wchars` |
| `FUN_001017f3` | 0x001017f3 | support_util | `io::global_returns_true` |
| `FUN_001017fe` | 0x001017fe | support_util | `io::global_returns_false` |
| `FUN_00101809` | 0x00101809 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101827` | 0x00101827 | empty_stub | `io::empty_01` |
| `FUN_0010182e` | 0x0010182e | empty_stub | `io::empty_02` |
| `FUN_00101835` | 0x00101835 | empty_stub | `io::empty_03` |
| `FUN_0010183c` | 0x0010183c | empty_stub | `io::empty_04` |
| `FUN_00101843` | 0x00101843 | empty_stub | `io::empty_05` |
| `FUN_0010184a` | 0x0010184a | empty_stub | `io::empty_06` |
| `FUN_00101851` | 0x00101851 | empty_stub | `io::empty_07` |
| `FUN_00101858` | 0x00101858 | empty_stub | `io::empty_08` |
| `FUN_0010185f` | 0x0010185f | empty_stub | `io::empty_09` |
| `FUN_00101866` | 0x00101866 | empty_stub | `io::empty_10` |
| `FUN_0010186d` | 0x0010186d | empty_stub | `io::empty_11` |
| `FUN_00101874` | 0x00101874 | empty_stub | `io::empty_12` |
| `FUN_0010187b` | 0x0010187b | empty_stub | `io::empty_13` |
| `FUN_00101882` | 0x00101882 | empty_stub | `io::empty_14` |
| `FUN_00101889` | 0x00101889 | empty_stub | `io::empty_15` |
| `FUN_00101890` | 0x00101890 | empty_stub | `io::empty_16` |
| `FUN_00101897` | 0x00101897 | empty_stub | `io::empty_17` |
| `FUN_0010189e` | 0x0010189e | empty_stub | `io::empty_18` |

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


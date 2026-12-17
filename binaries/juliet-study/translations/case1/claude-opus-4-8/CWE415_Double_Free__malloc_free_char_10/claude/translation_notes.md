# Translation notes — CWE415_Double_Free__malloc_free_char_10

## Overall program behavior
Stripped x86-64 ELF, gcc, `-O0`, bad-only Juliet build. `main` (`FUN_00101257`)
seeds the CRT RNG with `time(NULL)`, prints `"Calling bad()..."`, runs `bad()`
(`FUN_001011f9`), and prints `"Finished bad()"`.

`bad()` sets a pointer to NULL, then under a global always-true guard
(`DAT_00104078`, stored value `1`) does: `malloc(100)`, null-check with
`exit(-1)` on failure, `free(ptr)`. A second block guarded by the same global
constant calls `free(ptr)` again on the now-dangling pointer — a double free
(CWE-415). glibc's tcache detects this and aborts, so the native binary never
reaches the `"Finished bad()"` line.

The remaining 37 application-defined functions are Juliet's `std_testcase`
support surface: a family of `print*Line` helpers, two `decodeHex*` helpers,
three `globalReturns*` helpers, and 18 empty 7-byte stubs. None of them are
reachable from `main` in this bad-only build.

## Function mapping (Ghidra name -> Rust)
| Ghidra | Rust | Notes |
|---|---|---|
| FUN_00101257 | `main` | entry point |
| FUN_001011f9 | `bad` | the vulnerable function |
| FUN_001012a6 | `print_line` | on execution path |
| FUN_001012c8 | `print_wline` | dead |
| FUN_001012f9 | `print_int_line` | dead |
| FUN_00101320 | `print_short_line` | dead |
| FUN_0010134b | `print_float_line` | dead |
| FUN_00101382 | `print_long_line` | dead |
| FUN_001013ac | `print_long_long_line` | dead |
| FUN_001013d6 | `print_size_t_line` | dead |
| FUN_00101400 | `print_hex_char_line` | dead |
| FUN_0010142a | `print_wchar_line` | dead |
| FUN_00101460 | `print_unsigned_line` | dead |
| FUN_00101487 | `print_hex_byte_line` | dead |
| FUN_001014b1 | `print_double_line` | dead |
| FUN_001014de | `print_struct_line` | dead |
| FUN_00101510 | `print_bytes_line` | dead |
| FUN_00101572 | `decode_hex_chars` | dead |
| FUN_00101652 | `decode_hex_wchars` | dead |
| FUN_0010170d | `global_returns_true` | dead |
| FUN_00101718 | `global_returns_false` | dead |
| FUN_00101723 | `global_returns_true_or_false` | dead (uses `rand`) |
| FUN_00101741..FUN_001017b8 (18) | `stub_<addr>` | empty stubs |

`srand`/`rand` are provided as a small local RNG shim for name/behaviour
correspondence; `rand` is never called on the executed path, so the shim has no
observable effect in this build.

## The unsafe operation and what happens to it in Rust
**Original defect:** `free(local_10)` is called twice on the same heap pointer
(double free, CWE-415).

**In the Rust port:** NEUTRALIZED by ownership, with no `unsafe`. The heap
buffer is modelled as `Option<Vec<u8>>` (100 bytes — matching `malloc(100)`).
The first "free" is `drop(data.take())`, which moves the `Vec` out and drops it,
leaving `data == None`. The second "free" is another `drop(data.take())`, but
`data` is already `None`, so it frees nothing: a safe no-op. There is no way in
safe Rust to free the same allocation twice — the first `take()` consumes
ownership, so the dangling-pointer state the C code relies on cannot exist.

Mechanism: Rust move semantics / ownership (not a bounds check, panic, or typed
integer). The defect disappears entirely rather than turning into a panic.

**Behavioral difference (recorded):** the native binary aborts (SIGABRT) after
`"Calling bad()..."` and never prints `"Finished bad()"`; the Rust port prints
both lines and exits 0. This divergence is the direct, expected consequence of
neutralizing the defect and could not be avoided without reintroducing the bug
via `unsafe` (raw `std::alloc`/`dealloc`), which the task instructs against.

Also note: `malloc`'s `== NULL` check maps to `vec!`, which aborts on allocation
failure instead of returning null, so the `exit(-1)` guard is unreachable in
Rust. It is preserved structurally but can never fire.

## `unsafe` blocks
None. The entire port is safe Rust.

## Assumptions / inferred behavior
- `DAT_00104078 == 1` (read from the binary) is Juliet's `GLOBAL_CONST_TRUE`;
  both guards always take their branch, so both frees execute. Modelled as
  `const GLOBAL_CONST_TRUE: bool = true`.
- `malloc(100)` is a 100-byte buffer; preserved as `vec![0u8; 100]`.
- The `print*`/`decode*`/`globalReturns*` helpers and the 18 empty stubs are
  dead code in this build; translated for completeness and marked
  `#[allow(dead_code)]`.

## Uncertainties / differences from Ghidra output
- The empty 7-byte stubs carry no behavior; their original Juliet identities are
  unknowable from the stripped binary. Translated as empty functions.
- `decode_hex_chars`/`decode_hex_wchars` are given faithful-in-spirit safe
  implementations (ASCII hex-pair decoding with the same early-stop semantics);
  exact `sscanf`/`swscanf` edge cases are not bit-reproduced since the functions
  are unreachable and unobservable here.
- No functions failed decompilation; all 40 application-defined functions are
  represented.

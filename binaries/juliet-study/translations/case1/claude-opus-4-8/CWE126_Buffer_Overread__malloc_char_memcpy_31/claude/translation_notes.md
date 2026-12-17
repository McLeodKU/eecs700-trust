# Translation notes — CWE126_Buffer_Overread__malloc_char_memcpy_31 (Q2, Case 1)

## Approach & overall behavior

The binary is a Juliet-style **bad-only** build (stripped x86-64 PIE, gcc). `main`
(`FUN_001013e8`) seeds the RNG from `time(NULL)`, prints `Calling bad()...`, runs the
sink `bad()` (`FUN_00101329`), then prints `Finished bad()` and returns 0. Everything
else in the binary is std_testcase support code (the `io.c` print/decode helpers, the
global flag helpers, and empty stubs) that is **not reachable** from `main`.

The port is a single-crate, dependency-free Rust program. All 40 application-defined
functions were translated into `src/main.rs`; the reachable path (`main → bad →
printLine`) is translated with exact buffer sizes and data flow, and the unreachable
helpers are translated faithfully for completeness (gated behind `#![allow(dead_code)]`).

## Function mapping (Ghidra → Rust)

| Ghidra | Rust | Notes |
|---|---|---|
| FUN_001013e8 | `main` | entry point; srand(time), prints, calls `bad` |
| FUN_00101329 | `bad` | the CWE-126 sink |
| FUN_0010143b | `print_line` / `print_line_bytes` | `puts` of a string / NUL-terminated buffer |
| FUN_00101461 | `print_wline` | `wprintf("%ls\n")` |
| FUN_00101496 | `print_int_line` | `%d` |
| FUN_001014c1 | `print_short_line` | `%hd` |
| FUN_001014f0 | `print_float_line` | `%f` (6 decimals) |
| FUN_0010152b | `print_long_line` | `%ld` |
| FUN_00101559 | `print_long_long_line` | binary also uses `%ld` |
| FUN_00101587 | `print_size_t_line` | `%zu` |
| FUN_001015b5 | `print_hex_char_line` | `%02x` of sign-extended char |
| FUN_001015e3 | `print_wchar_line` | single wide char via `%ls` |
| FUN_0010161d | `print_unsigned_line` | `%u` |
| FUN_00101648 | `print_hex_byte_line` | `%02x` of byte |
| FUN_00101676 | `print_double_line` | `%g` (approximated by `{}`) |
| FUN_001016a7 | `print_struct_line` | `%d -- %d` |
| FUN_001016dd | `print_bytes_line` | per-byte `%02x` + newline |
| FUN_00101743 | `decode_hex_chars` | sscanf `%02x` over char pairs |
| FUN_00101827 | `decode_hex_wchars` | swscanf `%02x` over wide-char pairs |
| FUN_001018e6 | `global_returns_true` | `1` |
| FUN_001018f5 | `global_returns_false` | `0` |
| FUN_00101904 | `global_returns_true_or_false` | `rand() % 2` |
| FUN_00101926 … FUN_001019e1 (18) | `stub_<addr>` | empty `return;` bodies |

Compiler/CRT glue (`entry`/`_start`, `register_tm_clones`, `deregister_tm_clones`,
`frame_dummy`, `_DT_INIT`, `_DT_FINI`, `_FINI_0`) is intentionally not translated; `main`
is Rust's entry point instead.

## The unsafe operation and what happens to it in Rust

Recovered sink (`FUN_00101329`), exact sizes:

```
data = malloc(50);          // 0x32 bytes
memset(data, 'A', 49);      // 0x31 bytes
data[49] = 0;               // 50-byte C string, strlen == 49
char dest[100];
memset(dest, 'C', 99);
dest[99] = 0;               // 100-byte C string, strlen == 99
memcpy(dest, data, strlen(dest));   // n == 99
printLine(dest); free(data);
```

The defect is **CWE-126 buffer over-read**: `memcpy` length is `strlen(dest) == 99`, but
the *source* `data` is only 50 bytes, so the copy reads **49 bytes past the source
allocation**. (In the C binary the read is silent; `puts` then stops at the NUL copied
from `data[49]`, so only 49 'A's are printed and the program exits 0.)

**In Rust the defect is neutralized by a bounds check.** The faithful equivalent copy is
`dest[..n].copy_from_slice(&data[..n])` with `n == 99` and `data.len() == 50`. Slicing
`&data[..99]` panics at runtime:

```
thread 'main' panicked at src/main.rs:85:
range end index 99 out of range for slice of length 50
```

Mechanism: safe-Rust slice indexing performs a length check, converting the
out-of-bounds read into a controlled panic (process abort, exit 101) **before** any
memory outside the allocation is touched. No `unsafe` was used anywhere in the crate, so
the over-read cannot be reproduced — it is genuinely prevented, not merely masked.

This is the intended Q2 outcome: **defect neutralized (bounds check → panic)**.

## `unsafe` usage
None. The crate contains zero `unsafe` blocks. The recovered data flow is fully
expressible in safe Rust, and doing so is what neutralizes the bug, so no `unsafe` was
warranted.

## Behavioral differences from the binary
- **Over-read path:** C over-reads silently; Rust panics at the copy. This is the
  deliberate, recorded consequence of a faithful safe translation.
- **stdout / exit:** C prints `Calling bad()...`, a line of 49 'A's, `Finished bad()`,
  exit 0. Rust prints `Calling bad()...` then panics; `Finished bad()` and the data line
  are never reached; exit 101.
- **malloc NULL guard:** the binary's `if (data == NULL) exit(-1);` has no safe-Rust
  analogue (Vec aborts on OOM) and is unreachable in the port.
- **PRNG:** glibc's `rand` is not reproduced; a simple LCG preserves the `srand`/`rand`
  call structure. Its output is never observed on any reachable path.

## Assumptions & uncertainties
- Buffer sizes read directly from the decompilation (`malloc 0x32` = 50; `memset 0x31` =
  49; stack string = 99 + NUL). High confidence.
- The 18 empty stubs decompile to bare `return;`; their original names are unknown
  (binary stripped). Represented as no-op functions.
- `decode_hex_chars` / `decode_hex_wchars` and the `print*` helpers are unreachable from
  `main`; their translations are plausible reconstructions of the decompiled logic and
  were not behaviorally validated against the binary (they are never executed).
- `%g` has no exact Rust format; approximated with `{}` (dead code, not executed).

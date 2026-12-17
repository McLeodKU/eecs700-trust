# Translation notes — CWE416_Use_After_Free__malloc_free_int64_t_05

## Approach & program behavior
Stripped x86-64 ELF, gcc, little-endian. This is a **bad-only build** of a
Juliet use-after-free test case: `main` (FUN_0010128a) seeds the RNG, prints
`Calling bad()...`, runs `bad()` (FUN_001011f9), prints `Finished bad()`, and
returns 0. Observed stdout:

```
Calling bad()...
5
Finished bad()
```

`bad()` allocates 800 bytes (`malloc(800)` = 100 × `int64_t`), writes `5` to all
100 elements, `free()`s the block, then reads `data[0]` and prints it with
`printf("%ld\n", ...)` — the **use-after-free read** of a freed heap slot. Both
of `bad()`'s blocks are guarded by the global int `DAT_00104078` (value 1 in
`.data`), so both always execute. The translation preserves this control flow,
the 800-byte / 100-element sizing, the fill value 5, and all I/O.

The remaining functions are the Juliet `io.c` print helpers, the three
`staticReturns*` control-flow helpers, and 18 empty no-op functions. None are
reached from `main` in this bad-only build (dead code retained by the linker);
they are translated faithfully anyway.

## Function mapping (Ghidra FUN_<addr> → Rust)
| Ghidra | Role | Rust |
|---|---|---|
| FUN_001011f9 | bad() | `bad()` |
| FUN_0010128a | main() | `main()` |
| FUN_001012d9 | printLine (puts) | `print_line` |
| FUN_001012fb | printWLine | `print_w_line` |
| FUN_0010132c | printIntLine | `print_int_line` |
| FUN_00101353 | printShortLine | `print_short_line` |
| FUN_0010137e | printFloatLine | `print_float_line` |
| FUN_001013b5 | printLongLine | `print_long_line` |
| FUN_001013df | printLongLongLine | `print_long_long_line` |
| FUN_00101409 | printSizeTLine | `print_size_t_line` |
| FUN_00101433 | printHexCharLine | `print_hex_char_line` |
| FUN_0010145d | printWcharLine | `print_wchar_line` |
| FUN_00101493 | printUnsignedLine | `print_unsigned_line` |
| FUN_001014ba | printHexByteLine | `print_hex_byte_line` |
| FUN_001014e4 | printDoubleLine | `print_double_line` |
| FUN_00101511 | printStructLine | `print_struct_line` |
| FUN_00101543 | printBytesLine | `print_bytes_line` |
| FUN_001015a5 | decodeHexChars | `decode_hex_chars` |
| FUN_00101685 | decodeHexWChars | `decode_hex_wchars` |
| FUN_00101740 | staticReturnsTrue (→1) | `static_returns_true` |
| FUN_0010174b | staticReturnsFalse (→0) | `static_returns_false` |
| FUN_00101756 | staticReturnsTrueOrFalse (rand()%2) | `static_returns_true_or_false` |
| FUN_00101774 … FUN_001017eb (18) | empty no-op functions | `fun_00101774` … `fun_001017eb` |

Supporting shims: `time_now` (`time(NULL)`), `srand`/`rand` (POSIX LCG, only
reached by the dead `static_returns_true_or_false`).

## The unsafe operation and what happens to it in Rust
**Original defect:** `bad()` frees the 800-byte block, then reads `*local_10`
(`data[0]`) from the now-freed allocation and prints it — a classic
use-after-free (CWE-416).

**In the Rust port the defect is NEUTRALIZED** by ownership, not by a runtime
check. The allocation is a `Vec<i64>` owned by `bad`. Safe Rust cannot express
"free the allocation now, then read the same allocation later while it is
dangling": once a `Vec` is dropped there is no valid handle to its storage, and
the borrow checker/ownership model forbid holding one. The faithful rendering
therefore keeps the allocation alive across both guarded blocks and lets Rust
drop it at end of scope, after the read. The read observes the live value `5`,
so stdout and exit status are identical to the original — but no read of freed
memory ever occurs. There is **no `unsafe`** anywhere in the crate.

Mechanism, precisely: ownership/move semantics prevent the free-then-use data
flow; the read happens on live, owned memory.

## `unsafe` blocks
None. The port is entirely safe Rust (`std` only).

## Assumptions & inferred behavior
- `DAT_00104078` is a read-only global int = 1 (read directly from the binary);
  modeled as `const DAT_00104078: i32 = 1`. Both `bad()` blocks execute.
- `malloc(800)` = 100 × `int64_t` (8 bytes); modeled as `vec![0i64; 100]`.
- `printLongLongLine`/`printLongLine` use `printf("%ld\n")`; the freed value the
  original prints is the last-written 5.
- `main`'s `srand(time(NULL))` is reproduced for fidelity though it has no
  observable effect in this build (RNG is only consumed by dead code).

## Uncertainties / differences from Ghidra output
- The 18 empty functions (FUN_00101774…FUN_001017eb) decompile to bare
  prologue/`nop`/epilogue; their original source identity is unknown. Translated
  as empty `fn`s.
- `main`'s Ghidra return type is `undefined8` returning 0; Rust `main` returns
  `()` with implicit exit status 0 (equivalent observable result).
- Helper functions beyond `print_line`/`print_long_long_line` are never called
  in this bad-only build; marked `#[allow(dead_code)]`. No functions or
  observable behaviors are omitted.

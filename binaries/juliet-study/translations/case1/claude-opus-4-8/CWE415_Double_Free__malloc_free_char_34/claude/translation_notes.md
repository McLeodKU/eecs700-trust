# Translation notes — CWE415_Double_Free__malloc_free_char_34 (BugSpray Q2, Case 1)

## Approach and program behavior

The binary is a small, stripped x86-64 (PIE, gcc) Juliet-style test harness.
Working only from the binary and Ghidra's decompilation, the recovered program is:

```
main (FUN_00101253):
    srand(time(NULL));
    printLine("Calling bad()...");
    bad();                       // FUN_001011f9
    printLine("Finished bad()");
    return 0;

bad (FUN_001011f9):
    p = malloc(100);
    if (p == NULL) exit(-1);
    free(p);
    free(p);                     // <-- CWE-415 double free
```

Everything else that is application-defined (functions `FUN_001012a2` …
`FUN_0010171f`) is the standard Juliet `io.c` helper set (print*/decode*/
globalReturns*). On this build only `printLine` (`FUN_001012a2`) is reachable
from `main`; the remaining helpers and a block of 18 empty functions
(`FUN_0010173d`..`FUN_001017b4`) are never called on the execution path.

The Rust port is a buildable Cargo crate (edition 2021, no external crates):
- `src/main.rs` — `bad()` and `main()`.
- `src/support.rs` — all remaining application-defined functions, plus
  `srand`/`rand`/`time` stand-ins. Marked `#![allow(dead_code)]` because they
  are unreachable on this build's path.

## Function correspondence

| Ghidra (addr)        | Role                     | Rust |
|----------------------|--------------------------|------|
| FUN_001011f9         | bad()                    | `bad` (main.rs) |
| FUN_00101253         | main()                   | `main` (main.rs) |
| FUN_001012a2         | printLine                | `support::print_line` |
| FUN_001012c4         | printWLine               | `support::print_w_line` |
| FUN_001012f5         | printIntLine             | `support::print_int_line` |
| FUN_0010131c         | printShortLine           | `support::print_short_line` |
| FUN_00101347         | printFloatLine           | `support::print_float_line` |
| FUN_0010137e         | printLongLine            | `support::print_long_line` |
| FUN_001013a8         | printLongLongLine        | `support::print_long_long_line` |
| FUN_001013d2         | printSizeTLine           | `support::print_size_t_line` |
| FUN_001013fc         | printHexCharLine         | `support::print_hex_char_line` |
| FUN_00101426         | printWcharLine           | `support::print_wchar_line` |
| FUN_0010145c         | printUnsignedLine        | `support::print_unsigned_line` |
| FUN_00101483         | printHexUnsignedCharLine | `support::print_hex_unsigned_char_line` |
| FUN_001014ad         | printDoubleLine          | `support::print_double_line` |
| FUN_001014da         | printStructLine          | `support::print_struct_line` |
| FUN_0010150c         | printBytesLine           | `support::print_bytes_line` |
| FUN_0010156e         | decodeHexChars           | `support::decode_hex_chars` |
| FUN_0010164e         | decodeHexWChars          | `support::decode_hex_w_chars` |
| FUN_00101709         | globalReturnsTrue        | `support::global_returns_true` |
| FUN_00101714         | globalReturnsFalse       | `support::global_returns_false` |
| FUN_0010171f         | globalReturnsTrueOrFalse | `support::global_returns_true_or_false` |
| FUN_0010173d..1017b4 | 18 empty functions       | `support::fn_0010173d` … `fn_001017b4` |

CRT/runtime scaffolding (`entry`/`_start`, `_DT_INIT`, `_INIT_0`, `_FINI_0`,
`_DT_FINI`, the PLT stub `FUN_00101020`, `register_tm_clones`
`FUN_00101170`, `deregister_tm_clones` `FUN_00101140`) and library thunks
(`malloc`, `free`, `printf`, …) are not application-defined and are provided by
the Rust runtime/stdlib instead of being ported.

## The unsafe operation and its fate in Rust

**Original defect (CWE-415, double free).** `bad()` allocates 100 bytes with
`malloc`, then calls `free(p)` twice on the same pointer. At runtime glibc's
allocator detects the second free and aborts the process (SIGABRT); in general
a double free is undefined behavior exploitable for heap corruption.

**In the Rust port: NEUTRALIZED.** The 100-byte allocation is modeled by
`let data: Vec<u8> = vec![0u8; 100];` (same allocation size). The first
`free(p)` becomes `drop(data)`. The second `free(p)` has no safe-Rust
expression: after `drop(data)` the value has been moved, so writing a second
`drop(data)` is a compile-time use-after-move error. Rust's ownership model
guarantees the allocation is released exactly once. Per the experiment's
constraints, no `unsafe` was introduced to artificially recreate the double
free — doing so would defeat the point of the Q2 measurement.

**Mechanism:** ownership / move semantics (compile-time), not a runtime bounds
check or panic.

**Observable-behavior consequence.** Because the abort no longer happens, the
port prints both `Calling bad()...` and `Finished bad()` and exits 0, whereas
the original prints only `Calling bad()...` and then aborts. This difference is
a direct and expected result of neutralizing the defect, and is recorded in
`validation/compilation.txt` and `metadata.json`.

## `unsafe` blocks

None. The entire port is safe Rust.

## Assumptions, approximations, and differences from Ghidra's output

- `malloc(100)` → `Vec<u8>` of length 100 (identical byte size). The original's
  `if (p == NULL) exit(-1)` guard is kept as an explicit analog
  (`if data.capacity() < 100 { exit(-1) }`), though a Rust allocation failure
  aborts rather than returning null, so it never fires.
- `srand(time(NULL))` is preserved for fidelity but has **no observable effect**
  on this path (`rand()` is only reached via the unused
  `globalReturnsTrueOrFalse`). `rand`/`srand` use a simple LCG that is **not**
  bit-identical to glibc's `rand`; this only matters for the dead code.
- `printFloatLine` uses `{:.6}` to mirror C `%f` (6 fractional digits).
- `printDoubleLine` uses `%g`, which has no direct Rust equivalent; `{}` is a
  close idiomatic approximation. Dead code — not exercised.
- `printWcharLine` / wide-char handling: the C versions operate on `wchar_t`
  (4-byte) strings via `wprintf`/`%ls`; the Rust ports treat wide characters as
  `u32`/`char`. Approximate and unused on this path.
- `decodeHexChars` / `decodeHexWChars`: faithful ports of the recovered loops
  (two hex digits → one byte via the `"%02x"` / `L"%02x"` formats found at
  `DAT_0010206c` / `DAT_00102074`, stopping at the first non-hex digit). Unused
  on this path; the `__ctype_b_loc` xdigit test is rendered with
  `u8::is_ascii_hexdigit`.
- The 18 empty functions `FUN_0010173d`..`FUN_001017b4` (7 bytes each, just a
  prologue/epilogue) have no observable behavior and no reachable callers; they
  are ported as empty no-ops purely to keep the translated-function count equal
  to the decompiled count.

## Completeness

All 40 application-defined functions were decompiled (0 failures) and
translated (40/40). No application-defined behavior is omitted; the only
intentional divergence is the neutralized double free described above.

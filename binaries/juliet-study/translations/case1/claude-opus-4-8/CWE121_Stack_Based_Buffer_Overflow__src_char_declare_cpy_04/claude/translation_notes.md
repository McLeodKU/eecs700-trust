# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04

BugSpray Q2 (Case 1): binary → GhidraMCP decompilation → idiomatic Rust port.

## Program behavior

The binary is a stripped x86-64 PIE ELF, a "bad-only" Juliet build. Control flow:

- `main` (FUN_00101293): `srand(time(NULL))`, print `"Calling bad()..."`,
  call `bad()`, print `"Finished bad()"`, return 0.
- `bad()` (FUN_001011e9): fills a 100-byte source buffer with 99 `'A'` bytes
  plus a NUL terminator, zero-initializes a 50-byte destination buffer, then
  `strcpy`s source → destination. Copying 100 bytes into a 50-byte buffer is
  the CWE-121 stack buffer overflow. It then calls `printLine` on the source
  pointer.

Observable output on a non-crashing run would be the two banners plus the
`'A'…` string. In the faithful Rust port the overflow is reached before the
trailing banner.

## Function mapping (Ghidra → Rust)

| Ghidra            | Role (inferred)            | Rust symbol                      |
|-------------------|----------------------------|----------------------------------|
| FUN_00101293      | main                       | `main`                           |
| FUN_001011e9      | bad (sink)                 | `bad`                            |
| FUN_001012e2      | printLine                  | `print_line` / `print_line_str`  |
| FUN_00101304      | printWLine                 | `print_w_line`                   |
| FUN_00101335      | printIntLine               | `print_int_line`                 |
| FUN_0010135c      | printShortLine             | `print_short_line`               |
| FUN_00101387      | printFloatLine             | `print_float_line`               |
| FUN_001013be      | printLongLine              | `print_long_line`                |
| FUN_001013e8      | printLongLongLine          | `print_long_long_line`           |
| FUN_00101412      | printSize_tLine            | `print_size_t_line`              |
| FUN_0010143c      | printHexCharLine           | `print_hex_char_line`            |
| FUN_00101466      | printWcharLine             | `print_wchar_line`               |
| FUN_0010149c      | printUnsignedLine          | `print_unsigned_line`            |
| FUN_001014c3      | printHexUnsignedCharLine   | `print_hex_unsigned_char_line`   |
| FUN_001014ed      | printDoubleLine            | `print_double_line`              |
| FUN_0010151a      | printStructLine            | `print_struct_line`              |
| FUN_0010154c      | printBytesLine             | `print_bytes_line`               |
| FUN_001015ae      | decodeHexChars             | `decode_hex_chars`               |
| FUN_0010168e      | decodeHexWChars            | `decode_hex_wchars`              |
| FUN_00101749      | globalReturnsTrue          | `global_returns_true`            |
| FUN_00101754      | globalReturnsFalse         | `global_returns_false`           |
| FUN_0010175f      | globalReturnsTrueOrFalse   | `global_returns_true_or_false`   |
| FUN_0010177d..f4  | 18 empty do-nothing fns    | `empty_fn_0010177d` .. `_001017f4` |

Only `main`, `bad`, and `printLine` lie on the live call path. The remaining
functions are Juliet `std_testcase` support routines that are compiled into the
binary but not reached; they are ported for completeness and gated behind
`#![allow(dead_code)]`.

CRT / compiler-generated functions (`_DT_INIT`, `entry`/`_start`,
`FUN_00101020` PLT stub, `FUN_00101130` deregister_tm_clones, `FUN_00101160`
register_tm_clones, `_FINI_0`, `_INIT_0`, `_DT_FINI`) are not application code
and are intentionally not translated; `main` is recreated as Rust's `main`.

## Defect disposition (Q2)

Original unsafe operation: `strcpy(data /*50 bytes*/, source /*99 chars + NUL*/)`
in `bad()` — an out-of-bounds write of ~50 bytes past the destination stack
buffer (CWE-121).

Disposition in Rust: **NEUTRALIZED by a safe-language mechanism (bounds check
→ panic).** The port reproduces `strcpy` as an index-based byte copy into a
fixed `[u8; 50]`. The copy is written exactly as the C loop would run; it is
*not* truncated or guarded to hide the bug. When the index reaches 50, Rust's
slice bounds check fires and the program panics (`index out of bounds: the len
is 50 but the index is 50`, exit 101) rather than corrupting the stack. The
neutralization arises naturally from safe Rust semantics, not from a logic
change.

## `unsafe` usage

None. The crate contains zero `unsafe` blocks. The recovered data flow does not
require raw-pointer arithmetic to express, so safe slice indexing is used
throughout, which is precisely what converts the silent overflow into a panic.

## Assumptions and inferred behavior

- Buffer sizes 100 (source) and 50 (destination) are read directly from the
  decompilation (99-byte memset + NUL; 50 zeroed destination bytes). The binary
  reserves 104 stack bytes for the source and 64 for the destination; only the
  logical 100/50 sizes affect behavior, so the Rust arrays use 100/50.
- `printLine` is called in the binary with the *source* pointer (`local_10`).
  After a successful copy, source and destination hold the same string, so this
  is observationally identical to printing the destination. It is unreachable
  in practice because the copy panics first.
- `srand`/`rand` are represented with a minimal internal LCG. glibc's exact
  PRNG sequence is **not** reproduced, but `rand` is never invoked on the live
  path (only `globalReturnsTrueOrFalse`, which is uncalled, uses it), so there
  is no observable difference.
- Function roles (printLine, decodeHexChars, etc.) are inferred from format
  strings and signatures; the names are standard Juliet `std_testcase` helpers.

## Uncertainties / differences from Ghidra output

- The 18 empty functions carry no semantics; their original source names are
  unknown (stripped binary) and they are rendered as empty Rust fns.
- Wide-string helpers (`printWLine`, `printWcharLine`, `decodeHexWChars`) model
  C `wchar_t` (4-byte on this target) as Rust `char`; this is a faithful
  behavioral analog, not a byte-for-byte width match.
- No functionality was omitted from the live path. All 40 application-defined
  functions enumerated by Ghidra are represented in the Rust crate.

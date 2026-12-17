# Translation notes — CWE127_Buffer_Underread__CWE839_negative_07

## Approach & program behavior
Stripped x86-64 PIE ELF, analyzed with GhidraMCP. All functions are
Ghidra-named (`FUN_*`). The program is a Juliet test case compiled bad-only
(`-DINCLUDEMAIN -DOMITGOOD`): the recovered `main` (`FUN_00101230`) seeds the
RNG and calls only `bad()`.

Observable behavior of the original:
```
Calling bad()...
<one int printed via "%d\n" = buffer[-5], an out-of-bounds stack value>
Finished bad()
```
exit status 0.

`bad()` (`FUN_001011c9`) was decompiled by Ghidra as an almost-empty stub
because the decompiler proved `data > 9` always false and removed the
"too big" branch as unreachable. The real logic was recovered from the
disassembly of `0x001011c9`:
```
data = -1;
if (staticFive == 5) data = -5;          // staticFive == DAT_00104060 == 5
if (staticFive == 5) {
    int buffer[10] = {0};                // 40 bytes, XMM-zeroed on the stack
    if (data > 9)  printLine("ERROR: Array index is too big.");
    else           printIntLine(buffer[data]);   // signed cmp; NO data>=0 check
}
```
With `data == -5`, `data > 9` is false, so the sink reads `buffer[-5]` — a
read 20 bytes before the array (CWE-127 buffer under-read driven by the
CWE-839 negative index). Only the upper bound is checked; the missing lower
bound is the defect (`negative_07` = incomplete range check, variant 07 which
gates source and sink on `staticFive == 5`).

## Function mapping (Ghidra name -> Rust)
| Ghidra | Role | Rust |
|---|---|---|
| FUN_001011c9 | bad() | `bad` |
| FUN_00101230 | main() | `main` |
| FUN_0010127f | printLine | `print_line` |
| FUN_001012a1 | printWLine | `print_w_line` |
| FUN_001012d2 | printIntLine | `print_int_line` |
| FUN_001012f9 | printShortLine | `print_short_line` |
| FUN_00101324 | printFloatLine | `print_float_line` |
| FUN_0010135b | printLongLine | `print_long_line` |
| FUN_00101385 | printLongLongLine | `print_long_long_line` |
| FUN_001013af | printSizeTLine | `print_size_t_line` |
| FUN_001013d9 | printHexCharLine | `print_hex_char_line` |
| FUN_00101403 | printWcharLine | `print_wchar_line` |
| FUN_00101439 | printUnsignedLine | `print_unsigned_line` |
| FUN_00101460 | printHexUnsignedCharLine | `print_hex_unsigned_char_line` |
| FUN_0010148a | printDoubleLine | `print_double_line` |
| FUN_001014b7 | printStructLine | `print_struct_line` |
| FUN_001014e9 | printBytesLine | `print_bytes_line` |
| FUN_0010154b | decodeHexChars | `decode_hex_chars` |
| FUN_0010162b | decodeHexWChars | `decode_hex_wchars` |
| FUN_001016e6 | globalReturnsTrue | `global_returns_true` |
| FUN_001016f1 | globalReturnsFalse | `global_returns_false` |
| FUN_001016fc | globalReturnsTrueOrFalse | `global_returns_true_or_false` |

Only `main`, `bad`, `print_line`, `print_int_line` lie on the executed path.
The others are application code present in the binary (Juliet `std_testcase`
support) and are translated for completeness; they are marked with a
crate-level `#![allow(dead_code)]`.

## The unsafe operation and what happens in Rust
- **Original defect:** `printIntLine(buffer[data])` with `data == -5` reads
  `int` memory 20 bytes before a 10-element stack array — an out-of-bounds
  read of adjacent stack memory (CWE-127 / CWE-839).
- **In Rust:** `data` is `i32`; indexing requires `usize`, so the port writes
  `buffer[data as usize]`. `-5i32 as usize == 18446744073709551611`, which is
  `>= buffer.len()`, and Rust's mandatory slice/array bounds check panics
  (`index out of bounds`, exit 101) **before any memory is read**.
- **Verdict: NEUTRALIZED (yes).** The mechanism is the compiler-inserted
  bounds check on array indexing. The defect cannot read out-of-bounds memory;
  it becomes a deterministic panic.

## `unsafe` blocks
None. The translation is entirely safe Rust; no `unsafe` was needed to
represent the recovered behavior, and none was used to force-reproduce the
under-read (that would require reading memory outside the array, which the
control/data flow does not genuinely require — the index is a plain computed
value).

## Behavioral differences vs. the original (recorded, not "fixed")
- Original: prints a garbage int then `Finished bad()`, exits 0.
- Rust port: prints `Calling bad()...`, then panics on the indexing, exits
  101; `Finished bad()` is never printed. This divergence is the direct,
  intended consequence of safe-Rust bounds checking and is the Q2 result; the
  program logic (index = -5, upper-only check, same sink) was preserved
  faithfully and was not altered to avoid the panic.

## Assumptions & uncertainties
- `staticFive` modeled as `static STATIC_FIVE: i32 = 5` (matches
  `DAT_00104060 == 5` in `.data`).
- `srand(time(NULL))` modeled with a thread-local LCG seeded from wall-clock
  seconds. The RNG feeds only `global_returns_true_or_false`, which is never
  on the executed path, so its exact sequence is **not observable**; fidelity
  of the RNG values is therefore immaterial.
- `buffer` is 10 × `i32` (40 bytes), matching the XMM-zeroed stack region.
- `decode_hex_*` reproduce the pairwise hex-digit decode and the
  isxdigit/iswxdigit guards; exact `sscanf`/`swscanf` format-string edge cases
  (`&DAT_00102090`, `&DAT_00102098`, presumably `"%c"`/`"%lc"`) are inferred.
  These functions are unused in this build.
- Compiler-runtime functions (`entry`, `_DT_INIT`, `_INIT_0`, `_FINI_0`,
  `_DT_FINI`, `FUN_00101020`, `FUN_00101110`, `FUN_00101140`) and the trailing
  no-op 7-byte functions at `0x0010171a`..`0x00101791` (disassembly/alignment
  artifacts) are not application code and are intentionally omitted.

## Omitted functionality
None from the application set: all 22 application-defined functions are
translated.

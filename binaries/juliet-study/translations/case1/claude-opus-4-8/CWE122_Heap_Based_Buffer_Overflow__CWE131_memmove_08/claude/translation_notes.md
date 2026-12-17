# Translation notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08

## Approach and program behavior
Stripped x86-64 PIE ELF. Worked only from the binary and Ghidra 7.0.0 output.
The program is a single-path Juliet test harness:

```
main(): srand(time(NULL));
        printLine("Calling bad()...");
        bad();
        printLine("Finished bad()");
```

`bad()` is the vulnerable routine. `rand()` is never reached (the guard
`staticReturnsTrue()` is always true and the chosen branch does not use it).
All other functions are the Juliet `io.c` support helpers compiled into the
binary but not reached on the executed path.

## Function mapping (Ghidra -> Rust)
| Ghidra | role | Rust |
|---|---|---|
| FUN_001012a1 | main | `main` |
| FUN_0010121f | bad | `bad` |
| FUN_00101209 | staticReturnsTrue | `static_returns_true` |
| FUN_00101214 | staticReturnsFalse | `static_returns_false` |
| FUN_00101757 | globalReturnsTrue | `global_returns_true` |
| FUN_00101762 | globalReturnsFalse | `global_returns_false` |
| FUN_0010176d | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| FUN_001012f0 | printLine | `print_line` |
| FUN_00101312 | printWLine | `print_w_line` |
| FUN_00101343 | printIntLine | `print_int_line` |
| FUN_0010136a | printShortLine | `print_short_line` |
| FUN_00101395 | printFloatLine | `print_float_line` |
| FUN_001013cc | printLongLine | `print_long_line` |
| FUN_001013f6 | printLongLongLine | `print_long_long_line` |
| FUN_00101420 | printSizeTLine | `print_size_t_line` |
| FUN_0010144a | printHexCharLine | `print_hex_char_line` |
| FUN_00101474 | printWcharLine | `print_wchar_line` |
| FUN_001014aa | printUnsignedLine | `print_unsigned_line` |
| FUN_001014d1 | printHexByteLine | `print_hex_byte_line` |
| FUN_001014fb | printDoubleLine | `print_double_line` |
| FUN_00101528 | printStructLine | `print_struct_line` |
| FUN_0010155a | printBytes | `print_bytes` |
| FUN_001015bc | decodeHexChars | `decode_hex_chars` |
| FUN_0010169c | decodeHexWChars | `decode_hex_wchars` |

24 application-defined functions decompiled, 24 translated (counts match).
Excluded as non-application: CRT/startup glue (`_start`, `_init`, `_fini`,
`register_tm_clones`, `deregister_tm_clones`, `__do_global_dtors_aux`) and 18
compiler-emitted 7-byte `return;` stubs (`FUN_0010178b`, `FUN_00101792`..
`FUN_00101802`, almost certainly CFI/alignment padding). PLT thunks are libc.

## The unsafe operation and what happens to it in Rust
Original defect (CWE-122 heap buffer overflow via CWE-131 wrong size calc):
```
data = malloc(10);                 // 10-byte heap buffer
char source[40] = {0};             // 0x28 bytes (local_38[16]+local_28[16]+local_18[8])
memmove(data, source, 0x28);       // writes 40 bytes into a 10-byte buffer -> overflow
printIntLine(*(int*)data);
free(data);
```
The allocation is undersized for the 40-byte copy.

**In the Rust port the defect is NEUTRALIZED (not reproduced).** `data` is a
10-element `Vec<u8>` (malloc(10)) and `source` is `[0u8; 40]`. The copy is
written as the idiomatic safe slice copy
`data[..source.len()].copy_from_slice(&source)`. The destination slice range
`..40` is bounds-checked against `len()==10`, so the operation **panics**
(`range end index 40 out of range for slice of length 10`, process exit 101)
instead of writing past the allocation. Mechanism: safe Rust slice indexing /
length check. No heap memory is corrupted.

This follows the task rule to let safe semantics neutralize the bug naturally;
no `unsafe` was used anywhere in the crate (reproducing the overflow would have
required raw pointers / `unsafe`, which the control/data flow does not require).

### Observable-behavior difference
The original prints `0` then `Finished bad()` and exits 0 (the overflow is
silent given the zeroed source). The Rust port prints `Calling bad()...` then
panics before the int print and before `Finished bad()`, exiting 101. So memory
safety is preserved at the cost of a changed observable outcome (panic), which
is the honest result of translating the undersized copy into safe Rust.

## unsafe blocks
None.

## Assumptions / inferred behavior
- `source` is 40 contiguous zero bytes; inferred from the three zeroed stack
  slots (local_38/local_28/local_18 = 16+16+8) and the `memmove` size `0x28`.
- `*local_10` read as a native-endian `i32` (`undefined4`), matching `printIntLine`.
- `srand(time(NULL))` is kept for structural fidelity; a minimal non-glibc LCG
  backs `rand()`, which is never reached on the executed path.

## Uncertainties / differences from Ghidra
- `print_double_line` uses Rust `{}` rather than C `%g`; exact `%g` formatting
  is not reproduced (helper is off-path, never invoked).
- `decode_hex_chars`/`decode_hex_wchars` reimplement the `sscanf("%02x")` /
  `swscanf(L"%02x")` hex-pair parsing in safe Rust (off-path, never invoked).
- The 18 empty `return;` stubs and CRT glue are not represented in the port.
- No functions failed decompilation.

# Translation notes — CWE124_Buffer_Underwrite__CWE839_negative_08 (Q2, Case 2)

## Approach
Direct binary → Rust. The stripped ELF x86-64 PIE was imported into Ghidra via
GhidraMCP and auto-analyzed. All understanding came from **machine-level views
only**: instruction disassembly (`disassemble`/`get_functions include_disasm`),
the string table, globals, `.rodata` bytes (`read_memory`), call targets and
xrefs. **No decompiler tool was called** and no intermediate C/pseudocode was
written (every function bundle reports `"decompiled": false`).

## Program behavior
`main` (FUN_0010126c) seeds the RNG with `srand(time(0))`, prints
`"Calling bad()..."`, calls `bad`, prints `"Finished bad()"`, returns 0. Only
`bad()` is present (this is the "bad-only" build; no `good()` exists in `.text`).

`bad` (FUN_001011df):
- `int data = -1;`
- `if (staticReturnsTrue()) data = -5;`  (`0xfffffffb`)
- `if (staticReturnsTrue()) { int buffer[10] = {0}; if (data > 9) printLine("ERROR: Array index is negative."); else { buffer[data] = 1; for j in 0..=9 printIntLine(buffer[j]); } }`

Both `staticReturnsTrue()` calls return 1, so `data` is `-5` at the sink and the
`data > 9` branch is not taken.

## The defect (CWE839 → CWE124)
Only the **upper** bound is checked (`CMP data,9; JG error`). There is no minimum
(`data >= 0`) check, so `buffer[data]` with `data = -5` is a **stack buffer
underwrite** in the original program. The index is sign-extended (`CDQE`) and
used as a negative element offset.

## What happens in Rust: NEUTRALIZED (bounds-check panic)
The sink is translated idiomatically as `buffer[data as usize] = 1;` on a
`[i32; 10]`. For `data = -5`, `data as usize` is `18446744073709551611`, so the
safe-Rust bounds check **panics** ("index out of bounds") before any memory is
touched. Observed:
```
Calling bad()...
thread 'main' panicked: index out of bounds: the len is 10 but the index is 18446744073709551611
```
This neutralizes the underwrite: no silent out-of-bounds write occurs. (The
original C would instead write 4 bytes below `buffer` and then print ten `0`
lines followed by `Finished bad()`.) Per the experiment rules the safe semantics
were allowed to act naturally; the logic was **not** changed to "fix" the bug.

## `unsafe` usage
None. No `unsafe` block was needed; the control/data flow is expressible in safe
Rust, and reproducing the raw underwrite via `unsafe` was explicitly not required.

## Function → Rust mapping
| Address | Rust item | Role (recovered) |
|---------|-----------|------------------|
| 001011c9 | `static_returns_true` | returns int 1 |
| 001011d4 | `static_returns_false` | returns int 0 |
| 001011df | `bad` | vulnerable sink |
| 0010126c | `main` | entry logic |
| 001012bb | `print_line` | `puts` if non-NULL |
| 001012dd | `print_w_line` | `wprintf(L"%ls\n")` |
| 0010130e | `print_int_line` | `printf("%d\n")` |
| 00101335 | `print_short_line` | `printf("%hd\n")` |
| 00101360 | `print_float_line` | `printf("%f\n")` |
| 00101397 | `print_long_line` | `printf("%ld\n")` |
| 001013c1 | `print_long_long_line` | `printf("%ld\n")` |
| 001013eb | `print_size_t_line` | `printf("%zu\n")` |
| 00101415 | `print_hex_char_line` | `printf("%02x\n")` signed char |
| 0010143f | `print_wchar_line` | `printf("%ls\n", {v,0})` |
| 00101475 | `print_unsigned_line` | `printf("%u\n")` |
| 0010149c | `print_hex_unsigned_char_line` | `printf("%02x\n")` unsigned char |
| 001014c6 | `print_double_line` | `printf("%g\n")` |
| 001014f3 | `print_struct_line` | `printf("%d -- %d\n")` |
| 00101525 | `print_bytes_line` | per-byte `%02x` then `puts("")` |
| 00101587 | `decode_hex_chars` | sscanf `%02x` loop |
| 00101667 | `decode_hex_wchars` | swscanf `L%02x` loop |
| 00101722 | `global_returns_true` | returns 1 |
| 0010172d | `global_returns_false` | returns 0 |
| 00101738 | `global_returns_true_or_false` | `rand()%2` |
| 00101756–001017cd | `stub_*` (18) | empty-bodied `.text` functions |

## How quantities were recovered from assembly
- **Buffer size (10 × i32 = 40 bytes):** the sink zeroes `[rbp-0x30..rbp-0x08]`
  via two `MOVAPS` (16B each) + one `MOVQ` (8B) = 40 bytes, and indexes with
  `[rbp + rax*4 - 0x30]` (4-byte stride). → `[i32; 10]`.
- **`data` value/width/signedness:** `dword` slot initialized to `0xffffffff`
  (-1) then `0xfffffffb` (-5); signed index via `CDQE`; signed compare `JG`. → `i32`.
- **Upper-bound-only check:** `CMP dword,0x9; JG` with no lower-bound test.
- **Format strings:** read directly from `.rodata` (`read_memory` at 0x102048…):
  `"%d\n"`, `"%hd\n"`, `"%f\n"`, `"%ld\n"`, `"%zu\n"`, `"%02x\n"`, `"%ls\n"`,
  `"%u\n"`, `"%g\n"`, `"%d -- %d\n"`, `"%02x"`, empty string (0x102095), and the
  wide `L"%ls\n"` / `L"%02x"`.
- **Call arguments:** taken from register setup before each `CALL` (RDI/RSI/XMM0,
  `EAX=0/1` SSE-vararg count).

## Assumptions / uncertainties
- `FUN_001013c1` and `FUN_00101397` both use the `"%ld\n"` literal in this build;
  they are most likely `printLongLine`/`printLongLongLine` collapsed to the same
  format. Both reproduced as "print a long".
- The 18 empty `.text` functions (0x101756–0x1017cd) have no body in the binary
  (`push rbp; nop; pop rbp; ret`); they are reproduced as empty Rust functions.
  Their original source identities are not determinable from the stripped binary.
- `srand`/`rand`/`time` are reproduced with a std-based simplified LCG. Their only
  consumer, `global_returns_true_or_false`, is never called on the executed path,
  so the exact RNG sequence is not observable and does not affect program output.
- All 42 application-defined functions were disassembled and translated; CRT glue
  (`_start`, `register/deregister_tm_clones`, `__do_global_dtors_aux`,
  `frame_dummy`, `_init`/`_fini`) and PLT/import thunks are compiler/runtime
  provided and were not reimplemented.

# Translation notes — CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13

## Approach
Direct binary → Rust recompilation. The program was read only through Ghidra
machine-level views and written straight to idiomatic Rust. **No decompiler
tool was used** and no intermediate C/pseudo-C was produced.

Ghidra MCP views used:
- `disassemble_function` — instruction listings for every application function
  (saved verbatim in `../ghidra/disassembly.asm`).
- `list_strings` / `read_memory` — rodata format strings, the `"Calling bad()..."`
  / `"Finished bad()"` literals, the in-binary `source` immediates, and the
  `GLOBAL_CONST_FIVE` global (dword `0x05000000` at `0x00102090`).
- `find_functions` / `get_function_count` / `get_entry_points` / `get_metadata` —
  inventory, counts, entry point, format/arch.

## Program behavior
`entry`(`_start`, 0x1010f0) hands `main` (0x1012cf) to `__libc_start_main`.
`main`: `srand(time(NULL)); printLine("Calling bad()..."); bad(); printLine("Finished bad()");`
Only `printLine` (→ `puts`) is on the executed path; the rest of the
`std_testcase_io.c` helpers are linked but unreachable.

## Function → Rust correspondence
| binary (addr) | role | Rust |
|---|---|---|
| FUN_001012cf | main | `main` |
| FUN_001011d9 | bad (sink) | `bad` |
| FUN_0010131e | printLine | `print_line` |
| FUN_00101340 | printWLine | `print_wline` |
| FUN_00101371 | printIntLine | `print_int_line` |
| FUN_00101398 | printShortLine | `print_short_line` |
| FUN_001013c3 | printFloatLine | `print_float_line` |
| FUN_001013fa | printLongLine | `print_long_line` |
| FUN_00101424 | printLongLongLine | `print_long_long_line` |
| FUN_0010144e | printSize_tLine | `print_size_t_line` |
| FUN_00101478 | printHexCharLine | `print_hex_char_line` |
| FUN_001014a2 | printWcharLine | `print_wchar_line` |
| FUN_001014d8 | printUnsignedLine | `print_unsigned_line` |
| FUN_001014ff | printHexUnsignedCharLine | `print_hex_unsigned_char_line` |
| FUN_00101529 | printDoubleLine | `print_double_line` |
| FUN_00101556 | printStructLine | `print_struct_line` |
| FUN_00101588 | printBytesLine | `print_bytes_line` |
| FUN_001015ea | decodeHexChars | `decode_hex_chars` |
| FUN_001016ca | decodeHexWChars | `decode_hex_wchars` |
| FUN_00101785 | globalReturnsTrue | `global_returns_true` |
| FUN_00101790 | globalReturnsFalse | `global_returns_false` |
| FUN_0010179b | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| FUN_001017b9 … FUN_00101830 (18) | empty `void()` | `empty_fn_17b9 … empty_fn_1830` |

CRT/compiler glue (`entry`/`_start`, `_DT_INIT`, `_DT_FINI`, `_FINI_0`,
`register_tm_clones` 0x1120, `deregister_tm_clones` 0x1020, `frame_dummy`
0x1150) and PLT/GOT thunks are **not** application-defined and are not
translated. All 40 application functions disassembled and were translated.

## Quantities recovered from assembly
- **source string**: `MOV [RBP-0x33],0x4141414141414141` (8 bytes) +
  `MOV dword [RBP-0x2c],0x414141` ⇒ bytes `"AAAAAAAAAA\0"` (10 `'A'` + NUL).
  `strlen` (0x101050) ⇒ 10.
- **sink buffer size**: first `alloca` idiom
  `((16-1)+0x12)/16*16 = 32` physical bytes, logical request 10
  (`dataBadBuffer`). A second `alloca` (`…+0x13…`, logical 11, `dataGoodBuffer`)
  is allocated but never read by the sink; modeled as `_data_good_buffer`.
- **control flow**: `dword [0x00102090] == 5` (`GLOBAL_CONST_FIVE`, read as 5)
  guards `data = dataBadBuffer; data[0]='\0'`, so the branch is always taken.
- **copy loop**: `i` is 64-bit; guard `CMP i,(strlen+1); JC` ⇒ `i < strlen+1`,
  i.e. `for i in 0..=10` → 11 writes `data[i] = source[i]`.
- integer widths/signedness for the print helpers were recovered from the move
  widths / sign extension (MOVSX vs MOVZX) and the rodata format specifier
  (`%d`,`%hd`,`%f`,`%ld`,`%zu`,`%02x`,`%ls`,`%u`,`%g`,`%d -- %d`).

## The unsafe operation and its fate in Rust
Original defect (CWE193 off-by-one feeding CWE121 stack buffer overflow): the
sink writes `strlen(source)+1 == 11` bytes into the 10-byte `dataBadBuffer`,
overrunning it by one byte (`data[10]`). In the binary this is silent because
`alloca` rounded the reservation up to 32 bytes.

In Rust `data_bad_buffer` is `[u8; 10]`. The indexed write `data_bad_buffer[10]`
is **bounds-checked** and **panics** (`index out of bounds: len 10, index 10`)
before `printLine` is reached. **The defect is neutralized** by the safe-Rust
bounds check — the out-of-bounds store cannot occur. This is the natural
outcome of a faithful translation; no logic was changed to "fix" it.

## `unsafe`
None. The crate contains no `unsafe` blocks; the whole program expresses in
safe Rust.

## Assumptions / uncertainties
- The `alloca` logical sizes (10 and 11) are inferred from the two allocation
  idioms differing only by `+1` and from the source length; the physical
  reservation is 32 bytes for each (16-byte alignment + padding).
- `srand`/`time`/`rand` are shimmed with a simple LCG and system-clock seed.
  They produce no observable output in this program (`rand` only feeds the
  unreached `global_returns_true_or_false`), so the exact glibc sequence is not
  reproduced.
- The 18 empty `void()` functions have no body in the binary and are rendered
  as empty Rust functions.
- Wide-character and hex-decode helpers (`print_wline`, `decode_hex_*`) are
  unreached; they are translated for completeness using `std` equivalents of
  the observed `wprintf`/`sscanf`/`swscanf`/`iswxdigit` behavior.

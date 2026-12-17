# Translation Notes — CWE127_Buffer_Underread__CWE839_negative_07 (Q2, Case 2)

## Approach
Direct binary→Rust recompilation. The stripped x86-64 binary was imported into
Ghidra via the MCP server and auto-analyzed. Every application-defined function
was read at the machine level and the Rust port was written straight from that
understanding. No decompiler or C pseudocode was used at any point.

## Ghidra MCP views used (no decompiler)
- `import_file`, `get_metadata`, `get_entry_points`, `get_function_count`
- `find_functions` (enumeration)
- `disassemble_function` (instruction listings — the sole code view)
- `list_strings`, `read_memory` (rodata format strings, `.data` global value)
- `list_globals`
No `decompile_function` / `force_decompile` / equivalent was ever called.

## Program behavior
`main` (0x00101230): `srand(time(NULL)); printLine("Calling bad()..."); bad();
printLine("Finished bad()"); return 0;`

`bad` (0x001011c9):
- `int data = -1;`
- `if (staticFive == 5) data = -5;`  (0xfffffffb)
- `if (staticFive == 5) { int buffer[10] = {0}; if (data > 9)
  printLine("ERROR: Array index is too big."); else printIntLine(buffer[data]); }`

`staticFive` is a `.data` global at 0x00104060 whose observed value is `5`
(`read_memory` -> `05 00 00 00`). Both guard reads load it from memory, so both
branches are taken: `data` becomes `-5`, the `data > 9` signed test (JG) is
false, and `buffer[-5]` is read — a negative-index stack buffer underread
(CWE-127 via CWE-839).

## Function mapping (name/address -> Rust)
| Binary (addr)              | Rust fn                       |
|----------------------------|-------------------------------|
| bad 0x001011c9             | `bad`                         |
| main 0x00101230            | `main`                        |
| printLine 0x0010127f       | `print_line`                  |
| printWLine 0x001012a1      | `print_wline`                 |
| printIntLine 0x001012d2    | `print_int_line`              |
| printShortLine 0x001012f9  | `print_short_line`            |
| printFloatLine 0x00101324  | `print_float_line`            |
| printLongLine 0x0010135b   | `print_long_line`             |
| printLongLongLine 0x101385 | `print_long_long_line`        |
| printSizeTLine 0x001013af  | `print_size_t_line`           |
| printHexCharLine 0x1013d9  | `print_hex_char_line`         |
| printWcharLine 0x00101403  | `print_wchar_line`            |
| printUnsignedLine 0x101439 | `print_unsigned_line`         |
| printHexUnsignedCharLine 0x101460 | `print_hex_unsigned_char_line` |
| printDoubleLine 0x0010148a | `print_double_line`           |
| printStructLine 0x001014b7 | `print_struct_line`           |
| printBytesLine 0x001014e9  | `print_bytes_line`            |
| decodeHexChars 0x0010154b  | `decode_hex_chars`            |
| decodeHexWChars 0x0010162b | `decode_hex_wchars`           |
| globalReturnsTrue 0x1016e6 | `global_returns_true`         |
| globalReturnsFalse 0x1016f1| `global_returns_false`        |
| globalReturnsTrueOrFalse 0x1016fc | `global_returns_true_or_false` |

Only `bad`, `main`, `print_line`, `print_int_line` are reachable; the rest are
io.c test-harness helpers present in the binary (bad-only build) but never
called. They are translated faithfully and marked `#[allow(dead_code)]`.

## Quantities recovered from assembly
- **buffer size**: three XMM stores (`MOVAPS [RBP-0x30]`, `[RBP-0x20]`,
  `MOVQ [RBP-0x10]`) zero 40 bytes; indexing uses `[RBP + RAX*4 - 0x30]` ⇒
  `int buffer[10]` (4-byte stride). Rust: `[i32; 10]`.
- **data value / width**: `dword` stored `0xffffffff` then `0xfffffffb` ⇒
  32-bit signed int, values `-1` then `-5`. Rust `i32`.
- **guard**: `CMP dword[RBP-0x4],0x9; JG` ⇒ *signed* `data > 9`. With `data=-5`
  it is false, selecting the underread path.
- **index computation**: `CDQE` sign-extends `data` before `[RBP+RAX*4-0x30]` ⇒
  signed array index.
- **staticFive**: `dword [0x00104060]` compared to `5`; memory read = `5`.
- **format strings** (`read_memory` on .rodata): `"%d\n"` @0x10205c (printIntLine),
  `"%02x"` @0x102090 / `""` @0x102095 (printBytesLine/decode), `L"%ls\n"`
  @0x102048, etc. "ERROR: Array index is too big." @0x102008,
  "Calling bad()..." @0x102027, "Finished bad()" @0x102038.
- **call targets**: thunks resolved by address — puts@0x101030, printf@0x101050,
  srand@0x101060, time@0x101080, wprintf@0x101090, sscanf@0x1010a0,
  swscanf@0x101070, iswxdigit@0x101040, __ctype_b_loc@0x1010c0, rand@0x1010b0.

## The unsafe operation and what happens to it in Rust
Original defect: `buffer[data]` with `data == -5` on `int buffer[10]` reads
20 bytes *before* the array (stack underread), then prints that stale value and
the program exits 0.

In the Rust port the same signed index is used: `buffer[data as usize]`. Rust
array indexing takes a `usize`, so `-5i32 as usize` becomes
`18446744073709551611`, and the array's mandatory **bounds check panics**
(`index out of bounds: the len is 10 but the index is ...`). The out-of-bounds
read never executes.

**Defect neutralized: YES.** Mechanism: safe-Rust slice/array bounds check
(runtime panic), not a typed-integer or compile-time effect. Confirmed by
running the binary: it prints `Calling bad()...` then panics with exit code 101
(`"Finished bad()"` is never reached), whereas the C binary would print a
garbage integer and exit 0.

To keep this a *runtime* bounds-check rather than a compile error, `staticFive`
is modeled as an `AtomicI32` (a genuine runtime load, like the binary's
`.data` read). A plain `const` would let the compiler prove the index is
out of bounds and reject the program via the `unconditional_panic` lint.

## `unsafe` usage
None. The entire port is safe Rust. No `unsafe` block was needed; reproducing
the bug was not required because the task specifies letting safe semantics
neutralize it naturally.

## Assumptions / inferred behavior
- `srand`/`rand`/`time` are shimmed: `time_now()` from `std::time`, a small LCG
  for `rand`. Their only consumer (`global_returns_true_or_false`) is
  unreachable, so exact PRNG values are immaterial and produce no output.
- Dead io.c printers are rendered as idiomatic `println!` equivalents; their
  exact libc formatting (e.g. `%g`, `%f` width) is not byte-reproduced since
  they are never executed. This does not affect observable behavior.
- The 18 empty functions (`PUSH RBP; NOP; POP RBP; RET`) at 0x10171a..0x101791
  have no observable effect and no identifiable source mapping; they are
  recorded in the inventory/disassembly but not translated.

## Uncertainties
- Exact origin of the 18 empty no-op functions is unknown (likely compiler- or
  harness-emitted stubs); omitting them cannot change observable behavior.
- `printShortLine`/`printLongLongLine` names are inferred from argument width and
  format string; the binary is stripped so all names are reconstructed.

## Completeness
All 22 application-defined functions with real bodies were disassembled and
translated (22/22). The program's full observable behavior (reachable path
`main`→`bad`→`print_line`/`print_int_line`) is reproduced. No reachable function
or behavior is missing.

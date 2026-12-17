# Translation notes — Q2 / Case 2 (direct binary → Rust)

**Test:** `CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02`
**Binary:** x86-64 ELF PIE, stripped, GCC (Debian 14.2.0). Ghidra 7.0.0.
**Model:** claude-opus-4-8

## Method / tool usage
Worked exclusively from Ghidra MCP **non-decompiler** views:
- `import_file`, `get_metadata`, `get_entry_points`, `find_functions` — program structure.
- `disassemble_function` — instruction listings for every application-defined function (raw copy saved in `ghidra/disassembly.asm`).
- `list_strings` + `read_memory` (string_and_hex) on `.rodata` — format strings and literals.

**No decompiler tool was called** (no `decompile_function`, no pseudocode), and no
intermediate C reconstruction was produced. Rust was written directly from the
disassembly and data.

## Program behaviour (reachable path)
`entry` (0x1010f0) hands `main` (0x1012b6) to `__libc_start_main`. `main`:
`time(NULL)` → `srand` → `printLine("Calling bad()...")` → `bad()` →
`printLine("Finished bad()")`. **Only `bad()` is present** (good/G2B/B2G are
absent — a bad-only build). stdout of the original: `Calling bad()...`, then the
struct line `0 -- 0`, then `Finished bad()`.

## Data structures recovered from assembly
- `twoIntsStruct` = **8 bytes**: `int intOne` @+0, `int intTwo` @+4. Confirmed by
  `printStructLine` reads (`[RAX]`, `[RAX+4]`) and the `source[]` init stride
  (`[RBP + RAX*8 ...]`).

## The defect in `bad()` (FUN_001011d9)
Recovered quantities (all literals in the disassembly):
- alloca #1 requested `0x198` = **408 bytes = 51 structs** → `dataBadBuffer`,
  used as `data` (the planted small buffer).
- alloca #2 requested `0x328` = **808 bytes = 101 structs** → `dataGoodBuffer`,
  allocated but never referenced (dead).
- `source[100]` on the stack at `[RBP-0x340]`, init loop `i=0..=99` (cmp `0x63`,
  `JBE`) setting both int fields to 0.
- `memmove(data, source, 0x320)` — `0x320` = **800 bytes = 100 structs**.

The copy moves 100 structs into a 51-struct buffer → a **49-struct / 392-byte
stack overflow** (CWE-121 / CWE-805 incorrect length). Then
`printStructLine(data)` prints `data[0]`.

## Function mapping (address → Rust)
| addr | binary role | Rust |
|------|-------------|------|
| 0x11d9 | `bad()` | `bad()` |
| 0x12b6 | `main()` | `main()` |
| 0x1305 | `printLine` (puts) | `print_line` |
| 0x1327 | `printWLine` (wprintf `L"%ls\n"`) | `dead::print_wline` |
| 0x1358 | `printIntLine` `"%d\n"` | `dead::print_int_line` |
| 0x137f | `printShortLine` `"%hd\n"` (MOVSX i16) | `dead::print_short_line` |
| 0x13aa | `printFloatLine` `"%f\n"` (CVTSS2SD) | `dead::print_float_line` |
| 0x13e1 | `printLongLine` `"%ld\n"` | `dead::print_long_line` |
| 0x140b | `printLongLongLine` `"%ld\n"` | `dead::print_long_long_line` |
| 0x1435 | `printSizeTLine` `"%zu\n"` | `dead::print_size_t_line` |
| 0x145f | `printHexCharLine` `"%02x\n"` (MOVSX i8) | `dead::print_hex_char_line` |
| 0x1489 | `printWcharLine` `"%ls\n"` of `{wc,0}` | `dead::print_wchar_line` |
| 0x14bf | `printUnsignedLine` `"%u\n"` | `dead::print_unsigned_line` |
| 0x14e6 | `printHexCharLine` `"%02x\n"` (MOVZX u8) | `dead::print_hex_uchar_line` |
| 0x1510 | `printDoubleLine` `"%g\n"` | `dead::print_double_line` |
| 0x153d | `printStructLine` `"%d -- %d\n"` | `print_struct_line` |
| 0x156f | `printHexBytesLine` (per-byte `"%02x"`, `puts("")`) | `dead::print_hex_bytes_line` |
| 0x15d1 | `decodeHexChars` (sscanf `"%02x"`, `isxdigit`) | `dead::decode_hex_chars` |
| 0x16b1 | `decodeHexWChars` (swscanf `L"%02x"`, `iswxdigit`) | `dead::decode_hex_wchars` |
| 0x176c | `globalReturnsTrue` → 1 | `dead::global_returns_true` |
| 0x1777 | `globalReturnsFalse` → 0 | `dead::global_returns_false` |
| 0x1782 | `globalReturnsTrueOrFalse` → `rand()%2` | `dead::global_returns_true_or_false` |
| 0x17a0..0x1817 | 18 × empty `void f(void){}` | `dead::sub_1017a0` … `dead::sub_101817` |

All 40 application-defined functions were disassembled and translated.
CRT/compiler artifacts (`_DT_INIT`, `.plt.got` stub at 0x1020, `entry`,
`register/deregister_tm_clones`, `_FINI_0`, `_INIT_0`, `_DT_FINI`, PLT thunks)
are runtime boilerplate — inspected for classification, not translated.

How key quantities were recovered: buffer sizes from the alloca `ADD RAX,imm`
literals (0x198, 0x328); copy length from `MOV EDX,0x320` before the `memmove`
call; element size/field offsets from load/store strides; integer width &
signedness from `MOVSX`/`MOVZX`/`word`/`dword` and the format strings in
`.rodata` (`%d`, `%hd`, `%ld`, `%zu`, `%u`, `%02x`, `%g`, `%ls`, `%d -- %d`).

## Memory-safety outcome: **neutralized (yes)**
The faithful Rust keeps the exact sizes — `data` is a 51-element stack array and
the copy length is 100 elements — and performs the move with safe slicing:
`data[..100].copy_from_slice(&source[..100])`. Because `data` has length 51,
the slice expression `data[..100]` fails Rust's bounds check and the program
**panics before any out-of-bounds write**. The stack overflow therefore cannot
occur: the mechanism is a safe-Rust length/bounds check, not `unsafe`.

Behavioural divergence (recorded): the original completes the overflowing
`memmove` (undefined behaviour / stack corruption) and still prints `0 -- 0`
and `Finished bad()`, exiting 0; the Rust port prints `Calling bad()...` then
panics (`range end index 100 out of range for slice of length 51`) and exits
101. This divergence is the expected consequence of safe semantics neutralizing
the defect and was not introduced by changing program logic.

## `unsafe` usage
**None.** No `unsafe` blocks are used anywhere; the vulnerability was not
reproduced via `unsafe` (per the task constraint, the bug was allowed to be
neutralized naturally).

## Assumptions / uncertainties / omissions
- `srand`/`rand` are reimplemented with a tiny no-dependency LCG purely to keep
  `main`'s call structure; their only consumer (`globalReturnsTrueOrFalse`) is
  dead on the reachable path, so PRNG values are behaviourally irrelevant.
- The io.c helpers and the 18 empty functions are dead in this build (never
  reached from `main`); they are translated for completeness so the Rust
  function set matches the disassembled set. Their exact formatting edge cases
  (e.g. signed-char `%02x` sign extension, `%g`/`%f` precision, hex-decode
  loop break conditions) are approximated faithfully but, being unreachable,
  were not behaviourally validated.
- `dataGoodBuffer` (alloca #2) is allocated to mirror the binary but is never
  used, matching the binary exactly.
- Compiler optimization flags for the original are not recoverable from the
  stripped binary.

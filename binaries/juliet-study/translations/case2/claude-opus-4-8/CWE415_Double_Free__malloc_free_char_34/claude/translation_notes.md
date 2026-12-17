# Translation notes — CWE415_Double_Free__malloc_free_char_34 (Q2, Case 2)

## Recompilation approach
Direct binary→Rust recompilation. The stripped ELF64 x86-64 PIE was imported and
auto-analyzed in Ghidra; every application-defined function was read at the
machine level and translated straight to Rust. No intermediate C reconstruction
was produced and **no decompiler tool was called**.

## Ghidra MCP views used (no decompiler)
- `import_file` + auto-analysis; `get_metadata`, `get_entry_points`,
  `find_functions` for enumeration.
- `disassemble_function` for every application-defined function (raw listings
  saved verbatim in `ghidra/disassembly.asm`).
- `list_strings` and `read_memory` to recover rodata: the format strings and the
  wide-char (`wchar_t`, 4-byte) literals, and to confirm the 18 empty functions
  are the identical 7-byte `55 48 89 e5 90 5d c3` pattern.
- PLT/thunk targets (`find_functions`, call addresses) to identify library calls
  (malloc, free, puts, printf, wprintf, exit, time, srand, rand,
  `__isoc99_sscanf`, `__isoc99_swscanf`, iswxdigit, `__ctype_b_loc`).
Confirmation: no `decompile_function`/`force_decompile`/equivalent was used.

## Program behavior
`main` (`FUN_00101253`): `srand(time(NULL))`, `printLine("Calling bad()...")`,
`bad()`, `printLine("Finished bad()")`, return 0.
`bad` (`FUN_001011f9`): `malloc(100)`; if NULL `exit(-1)`; `free(data)`; alias the
pointer through a union (`dataCopy = data; data = dataCopy;` — the "_34" data
flow); `free(data)` **again** → double free.

## Function map (name/address → Rust)
| Address | Recovered role | Rust item |
|---|---|---|
| 001011f9 | bad() | `bad` |
| 00101253 | main() | `main` |
| 001012a2 | printLine | `print_line` |
| 001012c4 | printWLine | `print_wline` |
| 001012f5 | printIntLine | `print_int_line` |
| 0010131c | printShortLine | `print_short_line` |
| 00101347 | printFloatLine | `print_float_line` |
| 0010137e | printLongLine | `print_long_line` |
| 001013a8 | printLongLongLine | `print_long_long_line` |
| 001013d2 | printSizeTLine | `print_size_t_line` |
| 001013fc | printHexCharLine (signed) | `print_hex_char_line` |
| 00101426 | printWcharLine | `print_wchar_line` |
| 0010145c | printUnsignedLine | `print_unsigned_line` |
| 00101483 | printHexUnsignedCharLine | `print_hex_unsigned_char_line` |
| 001014ad | printDoubleLine | `print_double_line` |
| 001014da | printStructLine (two ints) | `print_struct_line` |
| 0010150c | printBytesLine | `print_bytes_line` |
| 0010156e | decodeHexChars | `decode_hex_chars` |
| 0010164e | decodeHexWChars | `decode_hex_wchars` |
| 00101709 | globalReturnsTrue | `global_returns_true` |
| 00101714 | globalReturnsFalse | `global_returns_false` |
| 0010171f | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| 0010173d, 00101744–001017b4 (18 total) | empty no-op functions | `empty_stub_*` |

Only `main → print_line / bad` is reachable; the print/decode/global helpers are
linked-in Juliet `io.c` support code that the program never calls (dead code).
They are translated faithfully and marked `#[allow(dead_code)]`.

## How key quantities were recovered from assembly
- **malloc size = 100**: `MOV EDI,0x64` before `CALL malloc` in `bad`.
- **NULL guard / exit(-1)**: `CMP [data],0` / `JNZ`; else `MOV EDI,0xffffffff` →
  `exit`.
- **Double free**: two `CALL 0x00101030` (free) on the same stack slot
  `[RBP-0x8]`, with a union round-trip through `[RBP-0x18]`/`[RBP-0x10]` between
  them.
- **Format strings / widths / signedness**: `read_memory` at the `LEA`-referenced
  rodata — `"%d\n"`, `"%hd\n"`, `"%f\n"`, `"%ld\n"`, `"%zu\n"`, `"%02x\n"`,
  `"%u\n"`, `"%g\n"`, `"%d -- %d\n"`, narrow `"%02x"`, wide `L"%ls\n"` and
  `L"%02x"`. Signedness from `MOVSX` (signed char/short) vs `MOVZX` (unsigned
  char); integer widths from operand sizes (`dword`/`qword`) and the printf
  conversions. `twoIntsStruct` layout from `[RAX]` and `[RAX+0x4]`.
- **wchar_t is 4 bytes**: the wide literals in rodata store one code unit per
  4 bytes (e.g. `25 00 00 00 6c 00 00 00 73 00 00 00 0a 00 00 00` = `L"%ls\n"`),
  and `decodeHexWChars` strides the source by 8 bytes per pair (`LEA [RAX*0x8]`).

## The unsafe operation and what happens to it in Rust
Original defect: **CWE-415 double free** — `free(data)` is called twice on the
same heap pointer in `bad()`.

In the Rust port `bad()` models the allocation as `Vec<u8>` of length 100 and the
first `free` as `drop(data)`. That `drop` **moves** the buffer; after it, `data`
is gone, so the aliased second free simply cannot be written in safe Rust (a
literal `drop(data)` is `error[E0382]: use of moved value`). The defect is
**neutralized by ownership/move semantics at compile time** — not by a runtime
check or panic, and with **no `unsafe`**.

Behavioral consequence (recorded divergence): the original, under glibc, aborts
with SIGABRT at the second free (double-free detection), so it would print only
`Calling bad()...`. The Rust port has no second free, so it prints both lines and
exits 0. Observable output up to the fault point (`Calling bad()...`) is
preserved; the program then completes normally instead of aborting. This
divergence is the expected, intended result of the safe-Rust translation and is
documented rather than "fixed" by changing logic.

## `unsafe` blocks
None. The entire crate is safe Rust.

## Assumptions / inferred behavior
- `srand(time(NULL))` seeds an RNG that `bad()` never consumes; `main` computes
  the time and feeds a small POSIX-style LCG (`mod crt`) only so the dead
  `globalReturnsTrueOrFalse` helper is faithful. It has no effect on output.
- Print helpers map C `printf`/`puts`/`wprintf` to Rust `println!`; `%f`→6
  fractional digits, `%g`/`%ls`/`%zu` to the nearest idiomatic Rust formatting.
  Exact byte-for-byte libc formatting of these dead helpers was not a goal since
  they are never called.
- The union alias in `bad()` is a value-level no-op (same pointer), so it emits
  no code in the Rust translation.

## Uncertainties / ambiguities
- The 18 empty functions (`0010173d`, `00101744..001017b4`) have identical
  no-op bodies, no cross-references, and no recoverable purpose from the stripped
  binary; they are reproduced as empty `empty_stub_*` fns to keep the
  translated-count equal to the disassembled-count, but their original source
  intent is unknown.
- `decodeHexChars`/`decodeHexWChars` signatures (pointer+length) were inferred
  from the stack-slot usage and loop bounds; their behavior is reproduced on
  slices. They are dead code, so this does not affect observable behavior.
- No `good()` function with real logic is present (OMITGOOD-style build); only
  `bad()` is exercised by `main`.

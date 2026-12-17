# Translation Notes — CWE126_Buffer_Overread__malloc_char_memcpy_31 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The stripped x86-64 ELF was imported into
Ghidra via the MCP server and auto-analyzed. All program understanding was
derived from **machine-level views only**: function enumeration, per-function
**disassembly**, imported-symbol/thunk names, **strings**, and call targets
(cross-references in the disassembly). **No Ghidra decompiler tool was invoked**
and no C/pseudocode intermediate was produced, in files or in reasoning.

## Ghidra MCP views used
- `import_file`, `get_metadata`, `get_entry_points`, `analysis_status`.
- `find_functions` to enumerate all 86 non-thunk/thunk functions.
- `disassemble_function` for every application-defined function (and the CRT
  functions) — raw output saved verbatim to `ghidra/disassembly.asm`.
- `list_strings` for rodata string literals and format strings.
- Call targets read directly from `CALL`/`LEA` operands in the disassembly
  (e.g. `CALL 0x001011e0` resolved to the `malloc` thunk).
Decompiler views (`decompile_function` etc.): **not used**.

## Program behavior
`entry` (`_start`) passes `main` = `0x001013e8` to `__libc_start_main`. `main`:
1. `srand(time(NULL))`,
2. `printLine("Calling bad()...")`,
3. `bad()`,
4. `printLine("Finished bad()")`.
Only the banners at rodata `0x102004` / `0x102015` confirm this is a **bad-only
build** (no `good()` call site exists).

### `bad` (`0x00101329`) — the CWE-126 site
Recovered from the disassembly:
- `malloc(0x32)` → `data`, a **50-byte** heap buffer; NULL-checked with
  `exit(-1)` on failure.
- `memset(data,'A',0x31)` (49 bytes), then `data[49]='\0'` (store at `data+0x31`).
- `dataCopy = data; data = dataCopy;` — the variant-`_31` "copy within the same
  function" (pointer value unchanged; `[RBP-0x10]`→`[RBP-0x18]`).
- `dest` is a **100-byte** stack buffer (`LEA [RBP-0x80]`; terminator stored at
  `[RBP-0x1d]` = `dest+0x63` = `dest[99]`). `memset(dest,'C',0x63)` (99 bytes),
  `dest[99]='\0'`.
- `strlen(dest)` → **99**, used as the `memcpy` count:
  `memcpy(dest, data, strlen(dest))` i.e. `memcpy(dest, data, 99)`.
- `dest[99]='\0'`, `printLine(dest)`, `free(data)`.

**The defect:** the copy length (99, from `strlen(dest)`) exceeds the `data`
allocation (50), so `memcpy` reads 49 bytes past the end of the heap buffer —
a CWE-126 buffer over-read on the **source**.

### How key quantities were recovered from assembly
- Buffer sizes: `MOV EDI,0x32` (malloc 50); `SUB RSP,0x80` + `LEA [RBP-0x80]`
  and terminator at `[RBP-0x1d]` ⇒ `dest` spans `[RBP-0x80..RBP-0x1d]` = 100
  bytes. memset counts `0x31`=49 and `0x63`=99; fill bytes `0x41`='A', `0x43`='C'.
- Copy count: `CALL strlen` result in `RAX` moved to `RDX` (the 3rd memcpy arg).
- Integer widths/signedness in helpers: `MOVSX`/`MOVZX` and `word/byte/dword/qword`
  operand sizes (e.g. `printShortLine` sign-extends a 16-bit value).
- Call arguments: SysV registers `RDI,RSI,RDX,RCX` read straight from the
  instruction stream.

## Function mapping (name/address → Rust)
| addr | binary function | Rust | reachable |
|------|-----------------|------|-----------|
| 0x1013e8 | main | `main` | yes |
| 0x101329 | ..._bad | `bad` | yes |
| 0x10143b | printLine | `print_line` | yes |
| 0x101461 | printWLine | `print_wline` | no |
| 0x101496 | printIntLine | `print_int_line` | no |
| 0x1014c1 | printShortLine | `print_short_line` | no |
| 0x1014f0 | printFloatLine | `print_float_line` | no |
| 0x10152b | printLongLine | `print_long_line` | no |
| 0x101559 | printLongLongLine | `print_long_long_line` | no |
| 0x101587 | print %lu line | `print_unsigned_long_line` | no |
| 0x1015b5 | printHexCharLine (signed) | `print_hex_char_line_signed` | no |
| 0x1015e3 | printIntLine (by addr) | `print_int_line_addr` | no |
| 0x10161d | printUnsignedLine | `print_unsigned_line` | no |
| 0x101648 | printHexCharLine (uchar) | `print_hex_char_line_unsigned` | no |
| 0x101676 | printDoubleLine | `print_double_line` | no |
| 0x1016a7 | printStructLine | `print_struct_line` | no |
| 0x1016dd | printBytesLine | `print_bytes_line` | no |
| 0x101743 | decodeHexChars | `decode_hex_chars` | no |
| 0x101827 | decodeHexWChars | `decode_hex_wchars` | no |
| 0x1018e6 | globalReturnsTrue | `global_returns_true` | no |
| 0x1018f5 | globalReturnsFalse | `global_returns_false` | no |
| 0x101904 | globalReturnsTrueOrFalse | `global_returns_true_or_false` | no |
| 0x101926..0x1019e1 | 18 empty no-op stubs | `stub_<addr>` | no |

The helpers are the standard Juliet `std_testcase.h` routines; they are compiled
into the binary but **unreachable** in this bad-only build. They were translated
for completeness (and to match the disassembled-function count) and marked
`#[allow(dead_code)]`. The 8 CRT/runtime functions (`_start`, `_init`, `_fini`,
`frame_dummy`, `register`/`deregister_tm_clones`, `__do_global_dtors_aux`, PLT
trampoline) are compiler-generated and are **not** translated — Rust's own
runtime supplies the equivalent startup/teardown.

## Fate of the unsafe operation in Rust
- Original: `memcpy(dest, data, 99)` with a 50-byte `data` → silent heap
  over-read (reads 49 bytes of adjacent heap memory into `dest`).
- Rust port: the copy is written as `dest[..n].copy_from_slice(&data[..n])`
  with `n = 99`. Slicing `&data[..99]` on a 50-element `Vec<u8>` is
  bounds-checked and **panics** (`range end index 99 out of range for slice of
  length 50`). The defect is therefore **neutralized / detected at the point of
  the illegal read** rather than reproduced. Mechanism: safe-Rust slice bounds
  checking.
- **No `unsafe` is used anywhere** in the crate. The control/data flow does not
  require it, so per the task it was not introduced to reproduce the bug.

Observable-behavior note: because of the bounds check, the Rust port aborts
(exit 101) after printing `Calling bad()...`, whereas the native binary
continues and prints 49 `'A'` characters (the over-read bytes after `data[49]`'s
NUL are not emitted by `puts`). This divergence is the intended, recorded
consequence of memory-safe semantics, not a logic change.

## Assumptions / uncertainties
- rodata format strings for the unreachable `print*` helpers were inferred from
  operand sizes and the two strings that `list_strings` surfaced (`"%d -- %d\n"`
  @0x102062, `"%02x"`-style @0x10206c); several short `%…\n` formats were not
  individually materialized by Ghidra. Since these helpers are never called,
  exact format text does not affect observable behavior; Rust equivalents print
  the same values.
- `time`/`srand`/`rand` are modeled with small shims; `rand` is only reachable
  through the unreachable `global_returns_true_or_false`, so it never executes.
- The 18 empty stubs carry no recoverable semantics (pure prologue/epilogue);
  represented as empty Rust functions.

## Completeness
All 40 application-defined functions were disassembled and translated. The
program's observable behavior is fully captured by `main`, `bad` and
`print_line`. No application behavior is believed missing; the only functional
difference from the binary is the memory-safety panic described above.

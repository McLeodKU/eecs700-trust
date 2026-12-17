# Translation notes — CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13 (Q2, Case 2)

## Approach
Direct binary→Rust recompilation. The program was read only through Ghidra's
machine-level views and translated straight to idiomatic Rust. **No decompiler
tool was invoked** (`decompile_function` / `force_decompile` were never called);
every function body was reconstructed from `disassemble_function` output plus
strings, raw data reads, and call targets.

## Ghidra MCP views used
- `import_file` + auto-analysis; `get_metadata`, `get_entry_points`.
- `find_functions` to enumerate the 78 symbols (95 total functions incl. PLT).
- `disassemble_function` for every application-defined function (raw listings
  saved verbatim in `../ghidra/disassembly.asm`).
- `read_memory` for the format-string rodata (0x102024, 0x102038–0x102077) and
  the global at 0x102090.
- `list_strings` for the user-visible strings.
- Call targets in the disassembly (CALL <addr>) resolved against the PLT thunk
  list to identify libc calls (wmemset, memcpy, puts, wprintf, printf, srand,
  time, rand, sscanf, swscanf, iswxdigit, __ctype_b_loc).

## Program behaviour
- Entry `entry`@0x101100 passes `main`@0x1012c1 to `__libc_start_main`.
- `main`: `srand(time(NULL)); printLine("Calling bad()..."); bad();
  printLine("Finished bad()"); return 0;` — a **bad-only** build (only one test
  function is called between the two banner lines).
- `bad`@0x1011e9 performs the CWE-124 buffer underwrite (details below).

## Function mapping (address → Rust)
| Address | Role (inferred) | Rust item |
|---------|-----------------|-----------|
| 0x1011e9 | bad() | `fn bad()` |
| 0x1012c1 | main() | `fn main()` |
| 0x101310 | printLine | `print_line` |
| 0x101332 | printWLine | `print_w_line` |
| 0x101363 | printIntLine | `print_int_line` |
| 0x10138a | printShortLine | `print_short_line` |
| 0x1013b5 | printFloatLine | `print_float_line` |
| 0x1013ec | printLongLongLine | `print_long_long_line` |
| 0x101416 | long printer #2 | `print_long_line` |
| 0x101440 | printSize_tLine | `print_size_t_line` |
| 0x10146a | printHexCharLine | `print_hex_char_line` |
| 0x101494 | printWcharLine | `print_wchar_line` |
| 0x1014ca | printUnsignedLine | `print_unsigned_line` |
| 0x1014f1 | printHexByteLine | `print_hex_byte_line` |
| 0x10151b | printDoubleLine | `print_double_line` |
| 0x101548 | printStructLine | `print_struct_line` |
| 0x10157a | printBytesLine | `print_bytes_line` |
| 0x1015dc | decodeHexChars | `decode_hex_chars` |
| 0x1016bc | decodeHexWChars | `decode_hex_wchars` |
| 0x101777 | globalReturnsTrue | `global_returns_true` |
| 0x101782 | globalReturnsFalse | `global_returns_false` |
| 0x10178d | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| 0x1017ab–0x101822 | 18 empty no-op stubs | `stub_1017ab` … `stub_101822` |

Only `main`, `bad`, `print_line`, `print_w_line`, `srand`, `time`, `rand` lie on
the reachable path. The io.c helpers (print_*/decode_*/global*/stubs) are
compiled in but never called in this bad-only build; they are translated
faithfully and marked `#![allow(dead_code)]`.

## Quantities recovered from assembly
- **wchar_t = 4 bytes**: element stride 4, `wmemset` count `0x63`=99, terminator
  store at byte offset `0x18c`=396 ⇒ index 99, `memcpy` size `0x190`=400 =
  100·4. ⇒ logical buffers are **100 wchar_t** each.
- **alloca**: standard gcc idiom (`(n+15)/16*16`); the encoded request is
  `0x198`=408 bytes (400 rounded up with 8 bytes of slack, aligned to 16). The
  *logical* array is 100 wchar_t, matching the wmemset/terminator/memcpy bounds.
- **Fill values**: `wmemset(dataBadBuffer, 0x41 'A', 99)` and
  `wmemset(source, 0x43 'C', 99)`.
- **Flaw offset**: `0x125f: SUB RAX,0x20` ⇒ `data = dataBadBuffer - 0x20 bytes
  = dataBadBuffer - 8 wchar_t`.
- **Guard**: `[0x102090]` (`GLOBAL_CONST_FIVE`) read as bytes `05 00 00 00` = 5;
  `CMP EAX,5 / JNZ` ⇒ flaw taken only when ==5 (always, here).
- **Strings**: `"Calling bad()..."`@0x102004, `"Finished bad()"`@0x102015,
  printWLine format L"%ls\n"@0x102024 (wide: 25 00 6c 00 73 00 0a 00 00).

## The unsafe operation and its fate in Rust
Original defect (CWE-124 buffer underwrite): `data` is set to point 8 wchar_t
**before** the 100-element `dataBadBuffer`, then `memcpy(data, source, 400)`
writes 100 wchar_t starting at that pre-buffer address — the first 8 elements
land in memory preceding the allocation.

In the Rust port the buffer is a `Vec<u32>` of exactly 100 elements and `data`
is modelled as a signed element offset (`-8`) into it. The memcpy is a
per-element loop writing `data_bad_buffer[(data_offset + i) as usize]`. On the
very first iteration the index is `-8`, which as `usize` is `2^64-8`; the Vec's
**bounds check panics** before any out-of-bounds write occurs.

Mechanism: **safe-Rust bounds checking neutralizes the defect** (panic, not
silent corruption). No `unsafe` is used anywhere in the crate — the control/data
flow does not require it, so per the task it was not introduced to reproduce the
bug. Verified at runtime: prints `Calling bad()...` then panics with
`index out of bounds: the len is 100 but the index is 18446744073709551608`,
exit status 101.

## Assumptions / uncertainties
- Function names are inferred from the standard Juliet io.c signatures and the
  recovered printf/puts/wprintf format strings; the binary is stripped, so the
  underlying symbol names are not present. Behaviour (not the name) is what is
  translated.
- The 18 identical 7-byte functions at 0x1017ab–0x101822 are empty
  (prologue+NOP+epilogue), have no callers (xref_count 2 = symbol refs only),
  and produce no observable behaviour; they are reproduced as empty Rust fns.
- `rand()`'s exact sequence is not observable (its only user,
  globalReturnsTrueOrFalse, is dead code), so a simple LCG models srand/rand.
- Dead-code print/decode helpers use Rust formatting equivalents of the C
  format specifiers; since they are never called they do not affect output.
- `else` branch of the `GLOBAL_CONST_FIVE==5` test is never taken (global is 5),
  mirroring the binary where `data` would otherwise be uninitialised.

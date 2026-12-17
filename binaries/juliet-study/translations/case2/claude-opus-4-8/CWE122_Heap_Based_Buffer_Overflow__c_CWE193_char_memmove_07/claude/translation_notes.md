# Translation notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07

BugSpray Q2, Case 2: direct binary→Rust recompilation. No intermediate C/pseudocode
was produced; Rust was written straight from assembly-level understanding.

## Ghidra MCP views used (no decompiler)
- `disassemble_function` — per-function instruction listings (saved verbatim to
  `ghidra/disassembly.asm`).
- `list_strings` / `read_memory` — .rodata format strings and the `staticFive` global.
- `find_functions` / `get_entry_points` / `get_metadata` — enumeration, entry point,
  format/arch.
No decompiler tool (`decompile_function`, `force_decompile`, `fields=decompiled_code`,
`run_script_inline`) was called. `get_functions` was used only for metadata (size),
never with decompiling fields.

## Program behavior
ELF x86-64 PIE, gcc 14.2.0, symbols stripped. `_start`(0x101130) calls
`__libc_start_main(main=0x1012a6)`. This is a Juliet **bad-only** build:

```
main():   srand(time(NULL)); printLine("Calling bad()..."); bad(); printLine("Finished bad()"); return 0;
bad():    data = NULL;
          if (staticFive == 5) { data = malloc(10); if (!data) exit(-1); }
          char source[11] = "AAAAAAAAAA";              // 10 'A' + '\0'
          memmove(data, source, strlen(source)+1);     // copies 11 bytes
          printLine(data); free(data);
```

Original observable behavior: prints `Calling bad()...`, then `AAAAAAAAAA`, then
`Finished bad()`, exit 0 (the 1-byte heap overflow writes a NUL just past a
malloc(10) chunk and is typically silently absorbed by glibc chunk rounding).

## Function mapping (name/address → Rust)
| Addr | Role | Rust |
|------|------|------|
| 0x1012a6 | main | `main` |
| 0x101219 | bad | `bad` |
| 0x1012f5 | printLine | `print_line` |
| 0x101317 | printWLine | `print_w_line` |
| 0x101348 | printIntLine | `print_int_line` |
| 0x10136f | printShortLine | `print_short_line` |
| 0x10139a | printFloatLine | `print_float_line` |
| 0x1013d1 | printLongLine | `print_long_line` |
| 0x1013fb | printLongLongLine | `print_long_long_line` |
| 0x101425 | printSizeTLine | `print_size_t_line` |
| 0x10144f | printHexCharLine (signed) | `print_hex_char_line_signed` |
| 0x101479 | printWcharLine | `print_wchar_line` |
| 0x1014af | printUnsignedLine | `print_unsigned_line` |
| 0x1014d6 | printHexCharLine (unsigned) | `print_hex_char_line` |
| 0x101500 | printDoubleLine | `print_double_line` |
| 0x10152d | printStructLine | `print_struct_line` |
| 0x10155f | printBytesLine | `print_bytes_line` |
| 0x1015c1 | decodeHexChars | `decode_hex_chars` |
| 0x1016a1 | decodeHexWChars | `decode_hex_wchars` |
| 0x10175c | globalReturnsTrue | `global_returns_true` |
| 0x101767 | globalReturnsFalse | `global_returns_false` |
| 0x101772 | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| 0x101790–0x101807 | 18 empty void stubs | `fun_00101790`…`fun_00101807` |

Only `main`, `bad`, `print_line` are reachable; everything else is dead Juliet
io.c support code / empty stubs, present in the binary but never called. They are
translated for completeness and marked `#![allow(dead_code)]`.

## Quantities recovered from assembly
- **malloc size = 10**: `MOV EDI,0xa; CALL malloc` (0x101234).
- **source contents/length = 11**: `MOV RAX,0x4141414141414141` → `[RBP-0x13]`
  (8 'A'), `MOV dword [RBP-0xc],0x414141` (overlaps at offset 7 → bytes 'A','A',
  'A','\0'). Net buffer = 10 'A' + NUL across `[RBP-0x13 .. RBP-0x8]` = 11 bytes.
- **copy count = strlen+1 = 11**: `CALL strlen` then `LEA RDX,[RAX+0x1]` (0x101274),
  RDX passed as the memmove length.
- **`staticFive` = 5**: `MOV EAX,[0x104088]; CMP EAX,5` (0x104088 holds 05 00 00 00).
- **Signedness of hex printers**: 0x10144f uses `MOVSX` (signed char), 0x1014d6
  uses `MOVZX` (unsigned char) — modeled as `i8` vs `u8`.
- **Integer widths**: printIntLine/printUnsignedLine use 32-bit (`dword`/EDI),
  printShortLine uses 16-bit (`word`, MOVSX), printLong/LongLong/SizeT use 64-bit
  (`qword`/RDI). Float via MOVSS+CVTSS2SD (`f32`→`f64`), double via MOVSD (`f64`).
- **Format strings** (.rodata): `%d\n`, `%hd\n`, `%f\n`, `%ld\n`, `%zu\n`,
  `%02x\n`, `%u\n`, `%g\n`, `%d -- %d\n`, `%02x`, `L"%ls\n"`, `L"%02x"`.

## The unsafe operation and its fate in Rust
Original defect: CWE-193 off-by-one producing a CWE-122 heap overflow —
`memmove(data /*10 bytes*/, source, 11)` writes one byte past the allocation.

In Rust, `bad()` allocates `vec![0u8; 10]` and performs the faithful copy as
`data[..n].copy_from_slice(&source[..n])` with `n == 11`. Safe Rust bounds-checks
the destination slice; `data[..11]` on a length-10 `Vec` **panics**
(`range end index 11 out of range for slice of length 10`, verified at runtime,
exit code 101). The out-of-bounds heap write therefore cannot happen.

**Defect neutralized: yes** — via the slice bounds check, with no `unsafe`.
This changes observable behavior precisely at the defect site: the Rust program
prints `Calling bad()...` and then aborts, instead of printing `AAAAAAAAAA` /
`Finished bad()` and exiting 0. This divergence is the intended Q2 outcome and is
reported rather than papered over.

## `unsafe` blocks
None. The entire port is safe Rust.

## Assumptions / uncertainties
- `staticFive` modeled as an immutable `static i32 = 5` (it is writable in `.data`
  but never written; value 5 forces the malloc path, matching the binary).
- `srand(time(NULL))` is reproduced as seeding a small module PRNG. It is never
  consumed on the reachable path (only the dead `global_returns_true_or_false`
  reads it), so it has no observable effect; the PRNG is **not** bit-compatible
  with glibc `rand()` (irrelevant: dead code).
- Dead io.c helpers were translated to their C-level signatures and documented
  format semantics. `printDoubleLine` uses Rust `{}` as an approximation of C
  `%g`; `print_w_line`/`print_wchar_line` model `wchar_t` as `u32`/`char`. These
  are never executed, so exact formatting fidelity is not behaviorally relevant.
- No function failed disassembly; 40/40 application-defined functions were read
  and translated.

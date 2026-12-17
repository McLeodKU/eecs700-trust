# Recompilation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012a6`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_00101219): if the .data global at 0x104088 (= 5) equals 5, data = malloc(10) (exit(-1) on NULL). A 10-char 'A' string is built on the stack and `memmove(data, source, strlen(source)+1)` copies 11 bytes; data is printed and freed.

**How quantities were recovered from assembly.** malloc EDI 0xa; overlapping stores at [RBP-0x13]/[RBP-0xc] => 10 'A' + NUL; length `strlen + 1` (`LEA RDX,[RAX+0x1]`). Library calls were named by
querying the PLT thunks with `get_functions(fields=signature)` (e.g. `CALL 0x001010a0` -> `malloc`).
Strings and constants came from `read_memory` on `.rodata`/`.data`. Integer widths follow the
operand sizes (dword = i32, qword = i64/pointer, byte = u8); signedness follows the condition codes
(`JS`/`JG`/`JLE` signed, `JC`/`JBE`/`JNC` unsigned) and `MOVSX`/`CDQE` vs `MOVZX`.


## Ghidra MCP views used / decompiler
Used: `import_file` (auto-analysis), `disassemble_function` for all 40 application-defined
functions (raw responses in ghidra/disassembly.asm), `get_functions` with `fields=signature` on the
PLT thunks only (the responses report `"decompiled": false`), `read_memory` for `.rodata`/`.data`,
`list_strings` once (on CWE415_Double_Free__malloc_free_char_10) for the shared format strings.
**No decompiler output was used**: no `decompiled_code` field, `decompile_function`,
`force_decompile` or `run_script_inline` call was made in this Case 2 run.
Disclosure: the same agent session had earlier produced the Case 1 translation of this binary from
Ghidra's decompilation (translations/claude/). The Case 2 crate was written fresh from the
disassembly and does not copy Case 1 files, but the earlier exposure cannot be ruled out as an
influence. Binary facts not re-queried in Case 2 (entry point, executable format) were
taken from Ghidra's output recorded at that earlier import (see metadata.json).

## Defect and what happens to it in Rust
Off-by-one heap overflow: 11 bytes into a 10-byte block. `dest[..11]` on a 10-byte `Vec` panics.

**Neutralized in Rust: yes.** The off-by-one copy is a bounds-checked slice that panics before writing.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_001012a6` | 0x001012a6 | main | `main` |
| `FUN_001012f5` | 0x001012f5 | support_io | `io::print_line` |
| `FUN_00101317` | 0x00101317 | support_io | `io::print_wline` |
| `FUN_00101348` | 0x00101348 | support_io | `io::print_int_line` |
| `FUN_0010136f` | 0x0010136f | support_io | `io::print_short_line` |
| `FUN_0010139a` | 0x0010139a | support_io | `io::print_float_line` |
| `FUN_001013d1` | 0x001013d1 | support_io | `io::print_long_line` |
| `FUN_001013fb` | 0x001013fb | support_io | `io::print_long_long_line` |
| `FUN_00101425` | 0x00101425 | support_io | `io::print_size_t_line` |
| `FUN_0010144f` | 0x0010144f | support_io | `io::print_hex_char_line` |
| `FUN_00101479` | 0x00101479 | support_io | `io::print_wchar_line` |
| `FUN_001014af` | 0x001014af | support_io | `io::print_unsigned_line` |
| `FUN_001014d6` | 0x001014d6 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101500` | 0x00101500 | support_io | `io::print_double_line` |
| `FUN_0010152d` | 0x0010152d | support_io | `io::print_struct_line` |
| `FUN_0010155f` | 0x0010155f | support_io | `io::print_bytes_line` |
| `FUN_001015c1` | 0x001015c1 | support_util | `io::decode_hex_chars` |
| `FUN_001016a1` | 0x001016a1 | support_util | `io::decode_hex_wchars` |
| `FUN_0010175c` | 0x0010175c | support_util | `io::global_returns_true` |
| `FUN_00101767` | 0x00101767 | support_util | `io::global_returns_false` |
| `FUN_00101772` | 0x00101772 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101790` | 0x00101790 | empty_stub | `io::empty_01` |
| `FUN_00101797` | 0x00101797 | empty_stub | `io::empty_02` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_03` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_04` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_05` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_06` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_07` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_08` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_09` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_10` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_11` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_12` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_13` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_14` |
| `FUN_001017f2` | 0x001017f2 | empty_stub | `io::empty_15` |
| `FUN_001017f9` | 0x001017f9 | empty_stub | `io::empty_16` |
| `FUN_00101800` | 0x00101800 | empty_stub | `io::empty_17` |
| `FUN_00101807` | 0x00101807 | empty_stub | `io::empty_18` |

Support-block names are descriptive names chosen from observed behaviour, not recovered symbols.
Ordered by address the block is: puts wrapper; `wprintf(L"%ls\n")` wrapper; printf wrappers for
"%d", "%hd", float as "%f", "%ld" (twice), "%zu", signed char as "%02x", wchar via narrow "%ls",
"%u", unsigned char "%02x", "%g", two ints "%d -- %d"; a byte-array hex printer; two hex
decoders (`sscanf("%02x")` with `__ctype_b_loc` mask 0x1000, and `swscanf` with `iswxdigit`); return-1;
return-0; `rand() % 2`; 18 empty functions (`PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET`) with no
callers. Compiler/CRT scaffolding (`_init`, PLT, `_start`, TM-clone helpers, `__do_global_dtors_aux`,
`frame_dummy`, `_fini`) is not application code and is not recompiled.

## Assumptions, uncertainties, ambiguities
- Guards that compare constants (`MOV EAX,0x5; CMP EAX,0x5`) or read constant globals are kept as
  Rust conditions on named constants with the observed value; the false branches (uninitialised
  pointers or NULL) are reached only if the constant changed and are modelled as `expect` panics.
- stdout orientation: narrow and wide writes share one C `FILE`; glibc fixes the orientation at the
  first write and silently drops writes of the other kind. `io.rs` models this. Wide/`%ls` output is
  converted as in the "C" locale (ASCII only; the binaries never call `setlocale`).
- Buffering: C stdout is fully buffered on a pipe, Rust's is line-buffered; this only shows when a
  process dies abnormally.
- `%f`/`%g` are reimplemented; `atoi`/`%d` scanning use strtol semantics (64-bit saturation then
  truncation to 32 bits), which is glibc behaviour rather than something visible in this binary.
- Pointer values are not reproduced: heap/stack layout, and therefore what an out-of-bounds access
  would have hit in the original, is outside the port.


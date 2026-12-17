# Recompilation notes: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012ba`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011e9): an alloca block of 100 wchar_t (99 L'A' + 0); under `MOV EAX,0x5; CMP EAX,0x5`, data = block - 8. A stack dest of 100 wchar_t (99 L'C' + 0) receives `memcpy(dest, data, 400)`; dest[99] = 0; dest is printed with the wide helper.

**How quantities were recovered from assembly.** rounding constant 0x198 => alloca(400); `SUB RAX,0x20` (8 wchar_t); memcpy EDX 0x190; dest [RBP-0x1a0], terminator [RBP-0x14]. Library calls were named by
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
Stack under-read: the copy source starts 32 bytes before the alloca block. Modelled as (buffer, offset -8); the source slice panics.

**Neutralized in Rust: yes.** The negative pointer offset turns into an out-of-range slice start that panics before reading.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012ba` | 0x001012ba | main | `main` |
| `FUN_00101309` | 0x00101309 | support_io | `io::print_line` |
| `FUN_0010132b` | 0x0010132b | support_io | `io::print_wline` |
| `FUN_0010135c` | 0x0010135c | support_io | `io::print_int_line` |
| `FUN_00101383` | 0x00101383 | support_io | `io::print_short_line` |
| `FUN_001013ae` | 0x001013ae | support_io | `io::print_float_line` |
| `FUN_001013e5` | 0x001013e5 | support_io | `io::print_long_line` |
| `FUN_0010140f` | 0x0010140f | support_io | `io::print_long_long_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_size_t_line` |
| `FUN_00101463` | 0x00101463 | support_io | `io::print_hex_char_line` |
| `FUN_0010148d` | 0x0010148d | support_io | `io::print_wchar_line` |
| `FUN_001014c3` | 0x001014c3 | support_io | `io::print_unsigned_line` |
| `FUN_001014ea` | 0x001014ea | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_double_line` |
| `FUN_00101541` | 0x00101541 | support_io | `io::print_struct_line` |
| `FUN_00101573` | 0x00101573 | support_io | `io::print_bytes_line` |
| `FUN_001015d5` | 0x001015d5 | support_util | `io::decode_hex_chars` |
| `FUN_001016b5` | 0x001016b5 | support_util | `io::decode_hex_wchars` |
| `FUN_00101770` | 0x00101770 | support_util | `io::global_returns_true` |
| `FUN_0010177b` | 0x0010177b | support_util | `io::global_returns_false` |
| `FUN_00101786` | 0x00101786 | support_util | `io::global_returns_true_or_false` |
| `FUN_001017a4` | 0x001017a4 | empty_stub | `io::empty_01` |
| `FUN_001017ab` | 0x001017ab | empty_stub | `io::empty_02` |
| `FUN_001017b2` | 0x001017b2 | empty_stub | `io::empty_03` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_04` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_05` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_06` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_07` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_08` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_09` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_10` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_11` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_12` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_13` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_14` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_15` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_16` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_17` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_18` |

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


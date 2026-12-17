# Recompilation notes: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012c1`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011e9): an alloca block of 100 wchar_t is filled with 99 L'A' + 0; if the .rodata constant at 0x102090 (= 5) equals 5, data = block - 8 wchar_t. A stack source of 100 wchar_t (99 L'C' + 0) is copied with `memcpy(data, source, 400)`, data[99] = 0, and data is printed with the `wprintf(L"%ls\n")` helper.

**How quantities were recovered from assembly.** rounding constant 0x198 => alloca(400) = 100 wchar_t (4-byte); `SUB RAX,0x20` = 8 elements before the block; memcpy EDX 0x190 (400); terminator offset 0x18c (index 99). Library calls were named by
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
Stack underwrite: the copy starts 32 bytes before the alloca block. The pointer is modelled as (buffer, offset = -8); the destination slice starts at `-8 as usize` and panics.

**Neutralized in Rust: yes.** The negative pointer offset turns into an out-of-range slice start that panics before writing.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012c1` | 0x001012c1 | main | `main` |
| `FUN_00101310` | 0x00101310 | support_io | `io::print_line` |
| `FUN_00101332` | 0x00101332 | support_io | `io::print_wline` |
| `FUN_00101363` | 0x00101363 | support_io | `io::print_int_line` |
| `FUN_0010138a` | 0x0010138a | support_io | `io::print_short_line` |
| `FUN_001013b5` | 0x001013b5 | support_io | `io::print_float_line` |
| `FUN_001013ec` | 0x001013ec | support_io | `io::print_long_line` |
| `FUN_00101416` | 0x00101416 | support_io | `io::print_long_long_line` |
| `FUN_00101440` | 0x00101440 | support_io | `io::print_size_t_line` |
| `FUN_0010146a` | 0x0010146a | support_io | `io::print_hex_char_line` |
| `FUN_00101494` | 0x00101494 | support_io | `io::print_wchar_line` |
| `FUN_001014ca` | 0x001014ca | support_io | `io::print_unsigned_line` |
| `FUN_001014f1` | 0x001014f1 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010151b` | 0x0010151b | support_io | `io::print_double_line` |
| `FUN_00101548` | 0x00101548 | support_io | `io::print_struct_line` |
| `FUN_0010157a` | 0x0010157a | support_io | `io::print_bytes_line` |
| `FUN_001015dc` | 0x001015dc | support_util | `io::decode_hex_chars` |
| `FUN_001016bc` | 0x001016bc | support_util | `io::decode_hex_wchars` |
| `FUN_00101777` | 0x00101777 | support_util | `io::global_returns_true` |
| `FUN_00101782` | 0x00101782 | support_util | `io::global_returns_false` |
| `FUN_0010178d` | 0x0010178d | support_util | `io::global_returns_true_or_false` |
| `FUN_001017ab` | 0x001017ab | empty_stub | `io::empty_01` |
| `FUN_001017b2` | 0x001017b2 | empty_stub | `io::empty_02` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_03` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_04` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_05` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_06` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_07` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_08` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_09` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_10` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_11` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_12` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_13` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_14` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_15` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_16` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_17` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_18` |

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


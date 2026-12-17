# Recompilation notes: CWE126_Buffer_Overread__CWE129_fgets_11 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_0010129c`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011e9): guarded by the shared helper returning 1 (FUN_00101752), reads an int with `fgets(buf,0xe,stdin)` + `atoi`; then zeroes a ten-int stack array and, if `data >= 0`, prints `buffer[data]`, else prints "ERROR: Array index is negative" (no trailing period in .rodata).

**How quantities were recovered from assembly.** fgets size 0xe; `JS` lower-bound check; read `[RBP + RAX*4 - 0x40]`. Library calls were named by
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
Stack over-read at `buffer[data]` for data >= 10. Only one bound of the index is checked in the binary; the out-of-range access is a raw `[RBP + RAX*4 - off]` (stack) or `[heap + RAX*4]` access. In Rust the index is a `usize` into a fixed-length array/`Vec`, so the access is bounds-checked and panics (`index out of bounds`) before any memory outside the buffer is touched.

**Neutralized in Rust: yes.** The out-of-bounds read is a bounds-checked index that panics for data >= 10.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_0010129c` | 0x0010129c | main | `main` |
| `FUN_001012eb` | 0x001012eb | support_io | `io::print_line` |
| `FUN_0010130d` | 0x0010130d | support_io | `io::print_wline` |
| `FUN_0010133e` | 0x0010133e | support_io | `io::print_int_line` |
| `FUN_00101365` | 0x00101365 | support_io | `io::print_short_line` |
| `FUN_00101390` | 0x00101390 | support_io | `io::print_float_line` |
| `FUN_001013c7` | 0x001013c7 | support_io | `io::print_long_line` |
| `FUN_001013f1` | 0x001013f1 | support_io | `io::print_long_long_line` |
| `FUN_0010141b` | 0x0010141b | support_io | `io::print_size_t_line` |
| `FUN_00101445` | 0x00101445 | support_io | `io::print_hex_char_line` |
| `FUN_0010146f` | 0x0010146f | support_io | `io::print_wchar_line` |
| `FUN_001014a5` | 0x001014a5 | support_io | `io::print_unsigned_line` |
| `FUN_001014cc` | 0x001014cc | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014f6` | 0x001014f6 | support_io | `io::print_double_line` |
| `FUN_00101523` | 0x00101523 | support_io | `io::print_struct_line` |
| `FUN_00101555` | 0x00101555 | support_io | `io::print_bytes_line` |
| `FUN_001015b7` | 0x001015b7 | support_util | `io::decode_hex_chars` |
| `FUN_00101697` | 0x00101697 | support_util | `io::decode_hex_wchars` |
| `FUN_00101752` | 0x00101752 | support_util | `io::global_returns_true` |
| `FUN_0010175d` | 0x0010175d | support_util | `io::global_returns_false` |
| `FUN_00101768` | 0x00101768 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101786` | 0x00101786 | empty_stub | `io::empty_01` |
| `FUN_0010178d` | 0x0010178d | empty_stub | `io::empty_02` |
| `FUN_00101794` | 0x00101794 | empty_stub | `io::empty_03` |
| `FUN_0010179b` | 0x0010179b | empty_stub | `io::empty_04` |
| `FUN_001017a2` | 0x001017a2 | empty_stub | `io::empty_05` |
| `FUN_001017a9` | 0x001017a9 | empty_stub | `io::empty_06` |
| `FUN_001017b0` | 0x001017b0 | empty_stub | `io::empty_07` |
| `FUN_001017b7` | 0x001017b7 | empty_stub | `io::empty_08` |
| `FUN_001017be` | 0x001017be | empty_stub | `io::empty_09` |
| `FUN_001017c5` | 0x001017c5 | empty_stub | `io::empty_10` |
| `FUN_001017cc` | 0x001017cc | empty_stub | `io::empty_11` |
| `FUN_001017d3` | 0x001017d3 | empty_stub | `io::empty_12` |
| `FUN_001017da` | 0x001017da | empty_stub | `io::empty_13` |
| `FUN_001017e1` | 0x001017e1 | empty_stub | `io::empty_14` |
| `FUN_001017e8` | 0x001017e8 | empty_stub | `io::empty_15` |
| `FUN_001017ef` | 0x001017ef | empty_stub | `io::empty_16` |
| `FUN_001017f6` | 0x001017f6 | empty_stub | `io::empty_17` |
| `FUN_001017fd` | 0x001017fd | empty_stub | `io::empty_18` |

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


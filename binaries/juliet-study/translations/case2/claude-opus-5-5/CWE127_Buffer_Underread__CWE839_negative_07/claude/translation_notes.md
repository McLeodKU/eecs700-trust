# Recompilation notes: CWE127_Buffer_Underread__CWE839_negative_07 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_00101230`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011c9): data = -1, set to -5 when the .data global at 0x104060 (= 5) equals 5; then (same guard) a ten-int stack array is zeroed and, if `data <= 9`, `buffer[data]` is printed, else "ERROR: Array index is too big.".

**How quantities were recovered from assembly.** 0xffffffff / 0xfffffffb; `CMP ..,0x9; JG`; CDQE; read `[RBP + RAX*4 - 0x30]`. Library calls were named by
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
Stack under-read: `buffer[-5]` reads 20 bytes below the array. As a `usize` index it is out of range and panics.

**Neutralized in Rust: yes.** The negative index becomes an out-of-range `usize` index and the bounds check panics before the read.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011c9` | 0x001011c9 | test_logic | `bad` |
| `FUN_00101230` | 0x00101230 | main | `main` |
| `FUN_0010127f` | 0x0010127f | support_io | `io::print_line` |
| `FUN_001012a1` | 0x001012a1 | support_io | `io::print_wline` |
| `FUN_001012d2` | 0x001012d2 | support_io | `io::print_int_line` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_short_line` |
| `FUN_00101324` | 0x00101324 | support_io | `io::print_float_line` |
| `FUN_0010135b` | 0x0010135b | support_io | `io::print_long_line` |
| `FUN_00101385` | 0x00101385 | support_io | `io::print_long_long_line` |
| `FUN_001013af` | 0x001013af | support_io | `io::print_size_t_line` |
| `FUN_001013d9` | 0x001013d9 | support_io | `io::print_hex_char_line` |
| `FUN_00101403` | 0x00101403 | support_io | `io::print_wchar_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_unsigned_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010148a` | 0x0010148a | support_io | `io::print_double_line` |
| `FUN_001014b7` | 0x001014b7 | support_io | `io::print_struct_line` |
| `FUN_001014e9` | 0x001014e9 | support_io | `io::print_bytes_line` |
| `FUN_0010154b` | 0x0010154b | support_util | `io::decode_hex_chars` |
| `FUN_0010162b` | 0x0010162b | support_util | `io::decode_hex_wchars` |
| `FUN_001016e6` | 0x001016e6 | support_util | `io::global_returns_true` |
| `FUN_001016f1` | 0x001016f1 | support_util | `io::global_returns_false` |
| `FUN_001016fc` | 0x001016fc | support_util | `io::global_returns_true_or_false` |
| `FUN_0010171a` | 0x0010171a | empty_stub | `io::empty_01` |
| `FUN_00101721` | 0x00101721 | empty_stub | `io::empty_02` |
| `FUN_00101728` | 0x00101728 | empty_stub | `io::empty_03` |
| `FUN_0010172f` | 0x0010172f | empty_stub | `io::empty_04` |
| `FUN_00101736` | 0x00101736 | empty_stub | `io::empty_05` |
| `FUN_0010173d` | 0x0010173d | empty_stub | `io::empty_06` |
| `FUN_00101744` | 0x00101744 | empty_stub | `io::empty_07` |
| `FUN_0010174b` | 0x0010174b | empty_stub | `io::empty_08` |
| `FUN_00101752` | 0x00101752 | empty_stub | `io::empty_09` |
| `FUN_00101759` | 0x00101759 | empty_stub | `io::empty_10` |
| `FUN_00101760` | 0x00101760 | empty_stub | `io::empty_11` |
| `FUN_00101767` | 0x00101767 | empty_stub | `io::empty_12` |
| `FUN_0010176e` | 0x0010176e | empty_stub | `io::empty_13` |
| `FUN_00101775` | 0x00101775 | empty_stub | `io::empty_14` |
| `FUN_0010177c` | 0x0010177c | empty_stub | `io::empty_15` |
| `FUN_00101783` | 0x00101783 | empty_stub | `io::empty_16` |
| `FUN_0010178a` | 0x0010178a | empty_stub | `io::empty_17` |
| `FUN_00101791` | 0x00101791 | empty_stub | `io::empty_18` |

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


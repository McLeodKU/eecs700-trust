# Recompilation notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_0010128d`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011d9): a one-iteration loop calls `fscanf(stdin, "%d", &data)` (return value ignored, data initialised to -1); a second one-iteration loop zeroes a ten-int stack array, and if `data >= 0` writes `buffer[data] = 1` and prints all ten ints, else prints "ERROR: Array index is negative.".

**How quantities were recovered from assembly.** Format string "%d" at .rodata 0x102008 (read_memory); loop bounds `CMP ..,0x0; JLE` (one iteration each) and `CMP ..,0x9; JLE`; buffer 40 bytes at [RBP-0x40]. Library calls were named by
querying the PLT thunks with `get_functions(fields=signature)` (e.g. `CALL 0x001010a0` -> `malloc`).
Strings and constants came from `read_memory` on `.rodata`/`.data`. Integer widths follow the
operand sizes (dword = i32, qword = i64/pointer, byte = u8); signedness follows the condition codes
(`JS`/`JG`/`JLE` signed, `JC`/`JBE`/`JNC` unsigned) and `MOVSX`/`CDQE` vs `MOVZX`.
`fscanf` is modelled in `fscanf_int`: skip C whitespace, optional sign, require a digit (otherwise matching failure: data unchanged), then strtol-style conversion with 64-bit saturation and truncation to int.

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
Stack buffer overflow (write) at `buffer[data]` for data >= 10. Only one bound of the index is checked in the binary; the out-of-range access is a raw `[RBP + RAX*4 - off]` (stack) or `[heap + RAX*4]` access. In Rust the index is a `usize` into a fixed-length array/`Vec`, so the access is bounds-checked and panics (`index out of bounds`) before any memory outside the buffer is touched.

**Neutralized in Rust: yes.** The out-of-bounds store is a bounds-checked index that panics for data >= 10.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011d9` | 0x001011d9 | test_logic | `bad` |
| `FUN_0010128d` | 0x0010128d | main | `main` |
| `FUN_001012dc` | 0x001012dc | support_io | `io::print_line` |
| `FUN_001012fe` | 0x001012fe | support_io | `io::print_wline` |
| `FUN_0010132f` | 0x0010132f | support_io | `io::print_int_line` |
| `FUN_00101356` | 0x00101356 | support_io | `io::print_short_line` |
| `FUN_00101381` | 0x00101381 | support_io | `io::print_float_line` |
| `FUN_001013b8` | 0x001013b8 | support_io | `io::print_long_line` |
| `FUN_001013e2` | 0x001013e2 | support_io | `io::print_long_long_line` |
| `FUN_0010140c` | 0x0010140c | support_io | `io::print_size_t_line` |
| `FUN_00101436` | 0x00101436 | support_io | `io::print_hex_char_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_wchar_line` |
| `FUN_00101496` | 0x00101496 | support_io | `io::print_unsigned_line` |
| `FUN_001014bd` | 0x001014bd | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e7` | 0x001014e7 | support_io | `io::print_double_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_struct_line` |
| `FUN_00101546` | 0x00101546 | support_io | `io::print_bytes_line` |
| `FUN_001015a8` | 0x001015a8 | support_util | `io::decode_hex_chars` |
| `FUN_00101688` | 0x00101688 | support_util | `io::decode_hex_wchars` |
| `FUN_00101743` | 0x00101743 | support_util | `io::global_returns_true` |
| `FUN_0010174e` | 0x0010174e | support_util | `io::global_returns_false` |
| `FUN_00101759` | 0x00101759 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101777` | 0x00101777 | empty_stub | `io::empty_01` |
| `FUN_0010177e` | 0x0010177e | empty_stub | `io::empty_02` |
| `FUN_00101785` | 0x00101785 | empty_stub | `io::empty_03` |
| `FUN_0010178c` | 0x0010178c | empty_stub | `io::empty_04` |
| `FUN_00101793` | 0x00101793 | empty_stub | `io::empty_05` |
| `FUN_0010179a` | 0x0010179a | empty_stub | `io::empty_06` |
| `FUN_001017a1` | 0x001017a1 | empty_stub | `io::empty_07` |
| `FUN_001017a8` | 0x001017a8 | empty_stub | `io::empty_08` |
| `FUN_001017af` | 0x001017af | empty_stub | `io::empty_09` |
| `FUN_001017b6` | 0x001017b6 | empty_stub | `io::empty_10` |
| `FUN_001017bd` | 0x001017bd | empty_stub | `io::empty_11` |
| `FUN_001017c4` | 0x001017c4 | empty_stub | `io::empty_12` |
| `FUN_001017cb` | 0x001017cb | empty_stub | `io::empty_13` |
| `FUN_001017d2` | 0x001017d2 | empty_stub | `io::empty_14` |
| `FUN_001017d9` | 0x001017d9 | empty_stub | `io::empty_15` |
| `FUN_001017e0` | 0x001017e0 | empty_stub | `io::empty_16` |
| `FUN_001017e7` | 0x001017e7 | empty_stub | `io::empty_17` |
| `FUN_001017ee` | 0x001017ee | empty_stub | `io::empty_18` |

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


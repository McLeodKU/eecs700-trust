# Recompilation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_0010133d`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_00101219): reads an int with `fgets(buf,0xe,stdin)` + `atoi` (data = -1 on failure, prints "fgets() failed."), copies it through two stack slots, mallocs 40 bytes (exit(-1) on NULL), zeroes ten ints, and if `data >= 0` writes `buffer[data] = 1` and prints all ten, else prints "ERROR: Array index is negative."; finally frees the buffer.

**How quantities were recovered from assembly.** malloc EDI 0x28 (40 bytes = ten ints); fgets size 0xe; `JS` lower-bound check; CDQE sign-extension. Library calls were named by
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
Heap overflow (write) at `buffer[data]` for data >= 10. Only one bound of the index is checked in the binary; the out-of-range access is a raw `[RBP + RAX*4 - off]` (stack) or `[heap + RAX*4]` access. In Rust the index is a `usize` into a fixed-length array/`Vec`, so the access is bounds-checked and panics (`index out of bounds`) before any memory outside the buffer is touched.

**Neutralized in Rust: yes.** The out-of-bounds heap store is a bounds-checked `Vec` index that panics for data >= 10.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_0010133d` | 0x0010133d | main | `main` |
| `FUN_0010138c` | 0x0010138c | support_io | `io::print_line` |
| `FUN_001013ae` | 0x001013ae | support_io | `io::print_wline` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_int_line` |
| `FUN_00101406` | 0x00101406 | support_io | `io::print_short_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_float_line` |
| `FUN_00101468` | 0x00101468 | support_io | `io::print_long_line` |
| `FUN_00101492` | 0x00101492 | support_io | `io::print_long_long_line` |
| `FUN_001014bc` | 0x001014bc | support_io | `io::print_size_t_line` |
| `FUN_001014e6` | 0x001014e6 | support_io | `io::print_hex_char_line` |
| `FUN_00101510` | 0x00101510 | support_io | `io::print_wchar_line` |
| `FUN_00101546` | 0x00101546 | support_io | `io::print_unsigned_line` |
| `FUN_0010156d` | 0x0010156d | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101597` | 0x00101597 | support_io | `io::print_double_line` |
| `FUN_001015c4` | 0x001015c4 | support_io | `io::print_struct_line` |
| `FUN_001015f6` | 0x001015f6 | support_io | `io::print_bytes_line` |
| `FUN_00101658` | 0x00101658 | support_util | `io::decode_hex_chars` |
| `FUN_00101738` | 0x00101738 | support_util | `io::decode_hex_wchars` |
| `FUN_001017f3` | 0x001017f3 | support_util | `io::global_returns_true` |
| `FUN_001017fe` | 0x001017fe | support_util | `io::global_returns_false` |
| `FUN_00101809` | 0x00101809 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101827` | 0x00101827 | empty_stub | `io::empty_01` |
| `FUN_0010182e` | 0x0010182e | empty_stub | `io::empty_02` |
| `FUN_00101835` | 0x00101835 | empty_stub | `io::empty_03` |
| `FUN_0010183c` | 0x0010183c | empty_stub | `io::empty_04` |
| `FUN_00101843` | 0x00101843 | empty_stub | `io::empty_05` |
| `FUN_0010184a` | 0x0010184a | empty_stub | `io::empty_06` |
| `FUN_00101851` | 0x00101851 | empty_stub | `io::empty_07` |
| `FUN_00101858` | 0x00101858 | empty_stub | `io::empty_08` |
| `FUN_0010185f` | 0x0010185f | empty_stub | `io::empty_09` |
| `FUN_00101866` | 0x00101866 | empty_stub | `io::empty_10` |
| `FUN_0010186d` | 0x0010186d | empty_stub | `io::empty_11` |
| `FUN_00101874` | 0x00101874 | empty_stub | `io::empty_12` |
| `FUN_0010187b` | 0x0010187b | empty_stub | `io::empty_13` |
| `FUN_00101882` | 0x00101882 | empty_stub | `io::empty_14` |
| `FUN_00101889` | 0x00101889 | empty_stub | `io::empty_15` |
| `FUN_00101890` | 0x00101890 | empty_stub | `io::empty_16` |
| `FUN_00101897` | 0x00101897 | empty_stub | `io::empty_17` |
| `FUN_0010189e` | 0x0010189e | empty_stub | `io::empty_18` |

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


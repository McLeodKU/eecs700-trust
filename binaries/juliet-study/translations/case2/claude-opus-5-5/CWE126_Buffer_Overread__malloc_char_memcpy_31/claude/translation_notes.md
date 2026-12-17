# Recompilation notes: CWE126_Buffer_Overread__malloc_char_memcpy_31 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012e4`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_00101229): data = malloc(50) filled with 49 'A' + NUL, passed through two stack copies; a 100-byte stack dest is filled with 99 'C' + NUL; `memcpy(dest, data, strlen(dest))` copies 99 bytes; dest[99] = 0; dest is printed; data is freed.

**How quantities were recovered from assembly.** malloc EDI 0x32 (50); memset EDX 0x31 / 0x63; memcpy length = strlen(dest) = 99; dest [RBP-0x80..-0x1c]. Library calls were named by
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
Heap over-read: 99 bytes read from a 50-byte block. `data[..99]` on a 50-byte `Vec` panics.

**Neutralized in Rust: yes.** The oversized source slice is bounds-checked and panics before reading past the block.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101229` | 0x00101229 | test_logic | `bad` |
| `FUN_001012e4` | 0x001012e4 | main | `main` |
| `FUN_00101333` | 0x00101333 | support_io | `io::print_line` |
| `FUN_00101355` | 0x00101355 | support_io | `io::print_wline` |
| `FUN_00101386` | 0x00101386 | support_io | `io::print_int_line` |
| `FUN_001013ad` | 0x001013ad | support_io | `io::print_short_line` |
| `FUN_001013d8` | 0x001013d8 | support_io | `io::print_float_line` |
| `FUN_0010140f` | 0x0010140f | support_io | `io::print_long_line` |
| `FUN_00101439` | 0x00101439 | support_io | `io::print_long_long_line` |
| `FUN_00101463` | 0x00101463 | support_io | `io::print_size_t_line` |
| `FUN_0010148d` | 0x0010148d | support_io | `io::print_hex_char_line` |
| `FUN_001014b7` | 0x001014b7 | support_io | `io::print_wchar_line` |
| `FUN_001014ed` | 0x001014ed | support_io | `io::print_unsigned_line` |
| `FUN_00101514` | 0x00101514 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010153e` | 0x0010153e | support_io | `io::print_double_line` |
| `FUN_0010156b` | 0x0010156b | support_io | `io::print_struct_line` |
| `FUN_0010159d` | 0x0010159d | support_io | `io::print_bytes_line` |
| `FUN_001015ff` | 0x001015ff | support_util | `io::decode_hex_chars` |
| `FUN_001016df` | 0x001016df | support_util | `io::decode_hex_wchars` |
| `FUN_0010179a` | 0x0010179a | support_util | `io::global_returns_true` |
| `FUN_001017a5` | 0x001017a5 | support_util | `io::global_returns_false` |
| `FUN_001017b0` | 0x001017b0 | support_util | `io::global_returns_true_or_false` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_01` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_02` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_03` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_04` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_05` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_06` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_07` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_08` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_09` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_10` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_11` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_12` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_13` |
| `FUN_00101829` | 0x00101829 | empty_stub | `io::empty_14` |
| `FUN_00101830` | 0x00101830 | empty_stub | `io::empty_15` |
| `FUN_00101837` | 0x00101837 | empty_stub | `io::empty_16` |
| `FUN_0010183e` | 0x0010183e | empty_stub | `io::empty_17` |
| `FUN_00101845` | 0x00101845 | empty_stub | `io::empty_18` |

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


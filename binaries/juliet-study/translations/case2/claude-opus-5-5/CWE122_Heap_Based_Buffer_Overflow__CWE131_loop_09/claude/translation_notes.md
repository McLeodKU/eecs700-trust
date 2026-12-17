# Recompilation notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_00101292`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011f9): if the .rodata constant at 0x102088 (= 1) is non-zero, data = malloc(10). A zeroed stack int[10] is copied element by element (`data[i] = source[i]`, i <= 9) with 4-byte stores; data[0] is printed with "%d"; data is freed.

**How quantities were recovered from assembly.** malloc EDI 0xa (10 bytes, CWE-131 wrong size); element stride 4 (`RAX*0x4`); loop `CMP ..,0x9; JBE`. Library calls were named by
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
Heap overflow: 40 bytes of ints stored into a 10-byte block. The block is a 10-byte `Vec<u8>` and each int is stored to `block[4i..4i+4]`; the store for i = 2 (bytes 8..12) panics.

**Neutralized in Rust: yes.** The store past the 10-byte block is a bounds-checked slice that panics (at i == 2).

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_00101292` | 0x00101292 | main | `main` |
| `FUN_001012e1` | 0x001012e1 | support_io | `io::print_line` |
| `FUN_00101303` | 0x00101303 | support_io | `io::print_wline` |
| `FUN_00101334` | 0x00101334 | support_io | `io::print_int_line` |
| `FUN_0010135b` | 0x0010135b | support_io | `io::print_short_line` |
| `FUN_00101386` | 0x00101386 | support_io | `io::print_float_line` |
| `FUN_001013bd` | 0x001013bd | support_io | `io::print_long_line` |
| `FUN_001013e7` | 0x001013e7 | support_io | `io::print_long_long_line` |
| `FUN_00101411` | 0x00101411 | support_io | `io::print_size_t_line` |
| `FUN_0010143b` | 0x0010143b | support_io | `io::print_hex_char_line` |
| `FUN_00101465` | 0x00101465 | support_io | `io::print_wchar_line` |
| `FUN_0010149b` | 0x0010149b | support_io | `io::print_unsigned_line` |
| `FUN_001014c2` | 0x001014c2 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014ec` | 0x001014ec | support_io | `io::print_double_line` |
| `FUN_00101519` | 0x00101519 | support_io | `io::print_struct_line` |
| `FUN_0010154b` | 0x0010154b | support_io | `io::print_bytes_line` |
| `FUN_001015ad` | 0x001015ad | support_util | `io::decode_hex_chars` |
| `FUN_0010168d` | 0x0010168d | support_util | `io::decode_hex_wchars` |
| `FUN_00101748` | 0x00101748 | support_util | `io::global_returns_true` |
| `FUN_00101753` | 0x00101753 | support_util | `io::global_returns_false` |
| `FUN_0010175e` | 0x0010175e | support_util | `io::global_returns_true_or_false` |
| `FUN_0010177c` | 0x0010177c | empty_stub | `io::empty_01` |
| `FUN_00101783` | 0x00101783 | empty_stub | `io::empty_02` |
| `FUN_0010178a` | 0x0010178a | empty_stub | `io::empty_03` |
| `FUN_00101791` | 0x00101791 | empty_stub | `io::empty_04` |
| `FUN_00101798` | 0x00101798 | empty_stub | `io::empty_05` |
| `FUN_0010179f` | 0x0010179f | empty_stub | `io::empty_06` |
| `FUN_001017a6` | 0x001017a6 | empty_stub | `io::empty_07` |
| `FUN_001017ad` | 0x001017ad | empty_stub | `io::empty_08` |
| `FUN_001017b4` | 0x001017b4 | empty_stub | `io::empty_09` |
| `FUN_001017bb` | 0x001017bb | empty_stub | `io::empty_10` |
| `FUN_001017c2` | 0x001017c2 | empty_stub | `io::empty_11` |
| `FUN_001017c9` | 0x001017c9 | empty_stub | `io::empty_12` |
| `FUN_001017d0` | 0x001017d0 | empty_stub | `io::empty_13` |
| `FUN_001017d7` | 0x001017d7 | empty_stub | `io::empty_14` |
| `FUN_001017de` | 0x001017de | empty_stub | `io::empty_15` |
| `FUN_001017e5` | 0x001017e5 | empty_stub | `io::empty_16` |
| `FUN_001017ec` | 0x001017ec | empty_stub | `io::empty_17` |
| `FUN_001017f3` | 0x001017f3 | empty_stub | `io::empty_18` |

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


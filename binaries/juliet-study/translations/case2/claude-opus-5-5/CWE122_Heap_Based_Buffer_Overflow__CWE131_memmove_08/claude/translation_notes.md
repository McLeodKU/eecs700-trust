# Recompilation notes: CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012a1`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_0010121f): if `static_returns_true()` (FUN_00101209, returns 1), data = malloc(10). A zeroed stack int[10] (40 bytes) is copied with `memmove(data, source, 40)`; data[0] is printed with "%d" and data is freed. FUN_00101214 returns 0 and has no callers.

**How quantities were recovered from assembly.** malloc EDI 0xa; memmove EDX 0x28 (40); source 40 bytes at [RBP-0x30]. Library calls were named by
querying the PLT thunks with `get_functions(fields=signature)` (e.g. `CALL 0x001010a0` -> `malloc`).
Strings and constants came from `read_memory` on `.rodata`/`.data`. Integer widths follow the
operand sizes (dword = i32, qword = i64/pointer, byte = u8); signedness follows the condition codes
(`JS`/`JG`/`JLE` signed, `JC`/`JBE`/`JNC` unsigned) and `MOVSX`/`CDQE` vs `MOVZX`.


## Ghidra MCP views used / decompiler
Used: `import_file` (auto-analysis), `disassemble_function` for all 42 application-defined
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
Heap overflow: 40 bytes into a 10-byte block. `block[..40]` on a 10-byte `Vec<u8>` panics.

**Neutralized in Rust: yes.** The oversized copy is a bounds-checked slice that panics before writing.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101209` | 0x00101209 | test_util | `static_returns_true` |
| `FUN_00101214` | 0x00101214 | test_util | `static_returns_false` |
| `FUN_0010121f` | 0x0010121f | test_logic | `bad` |
| `FUN_001012a1` | 0x001012a1 | main | `main` |
| `FUN_001012f0` | 0x001012f0 | support_io | `io::print_line` |
| `FUN_00101312` | 0x00101312 | support_io | `io::print_wline` |
| `FUN_00101343` | 0x00101343 | support_io | `io::print_int_line` |
| `FUN_0010136a` | 0x0010136a | support_io | `io::print_short_line` |
| `FUN_00101395` | 0x00101395 | support_io | `io::print_float_line` |
| `FUN_001013cc` | 0x001013cc | support_io | `io::print_long_line` |
| `FUN_001013f6` | 0x001013f6 | support_io | `io::print_long_long_line` |
| `FUN_00101420` | 0x00101420 | support_io | `io::print_size_t_line` |
| `FUN_0010144a` | 0x0010144a | support_io | `io::print_hex_char_line` |
| `FUN_00101474` | 0x00101474 | support_io | `io::print_wchar_line` |
| `FUN_001014aa` | 0x001014aa | support_io | `io::print_unsigned_line` |
| `FUN_001014d1` | 0x001014d1 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014fb` | 0x001014fb | support_io | `io::print_double_line` |
| `FUN_00101528` | 0x00101528 | support_io | `io::print_struct_line` |
| `FUN_0010155a` | 0x0010155a | support_io | `io::print_bytes_line` |
| `FUN_001015bc` | 0x001015bc | support_util | `io::decode_hex_chars` |
| `FUN_0010169c` | 0x0010169c | support_util | `io::decode_hex_wchars` |
| `FUN_00101757` | 0x00101757 | support_util | `io::global_returns_true` |
| `FUN_00101762` | 0x00101762 | support_util | `io::global_returns_false` |
| `FUN_0010176d` | 0x0010176d | support_util | `io::global_returns_true_or_false` |
| `FUN_0010178b` | 0x0010178b | empty_stub | `io::empty_01` |
| `FUN_00101792` | 0x00101792 | empty_stub | `io::empty_02` |
| `FUN_00101799` | 0x00101799 | empty_stub | `io::empty_03` |
| `FUN_001017a0` | 0x001017a0 | empty_stub | `io::empty_04` |
| `FUN_001017a7` | 0x001017a7 | empty_stub | `io::empty_05` |
| `FUN_001017ae` | 0x001017ae | empty_stub | `io::empty_06` |
| `FUN_001017b5` | 0x001017b5 | empty_stub | `io::empty_07` |
| `FUN_001017bc` | 0x001017bc | empty_stub | `io::empty_08` |
| `FUN_001017c3` | 0x001017c3 | empty_stub | `io::empty_09` |
| `FUN_001017ca` | 0x001017ca | empty_stub | `io::empty_10` |
| `FUN_001017d1` | 0x001017d1 | empty_stub | `io::empty_11` |
| `FUN_001017d8` | 0x001017d8 | empty_stub | `io::empty_12` |
| `FUN_001017df` | 0x001017df | empty_stub | `io::empty_13` |
| `FUN_001017e6` | 0x001017e6 | empty_stub | `io::empty_14` |
| `FUN_001017ed` | 0x001017ed | empty_stub | `io::empty_15` |
| `FUN_001017f4` | 0x001017f4 | empty_stub | `io::empty_16` |
| `FUN_001017fb` | 0x001017fb | empty_stub | `io::empty_17` |
| `FUN_00101802` | 0x00101802 | empty_stub | `io::empty_18` |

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


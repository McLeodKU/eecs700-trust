# Recompilation notes: CWE415_Double_Free__malloc_free_char_10 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_00101257`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011f9): if the .data global at 0x104078 (= 1) is non-zero, data = malloc(100) (exit(-1) on NULL) and `free(data)`; if the global is non-zero again, `free(data)` a second time.

**How quantities were recovered from assembly.** malloc EDI 0x64 (100); both frees take the same [RBP-0x8] slot. Library calls were named by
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
Double free (CWE-415): glibc aborts with "free(): double free detected in tcache 2" (SIGABRT). In Rust the heap block is an owning `Option<Vec<u8>>`; `free` moves the value out (`take()`) and drops it, so the second `free` sees `None` and does nothing. A literal two-`drop` transliteration does not compile (E0382, validation/compilation.txt).

**Neutralized in Rust: yes.** Ownership makes a second release of the same allocation impossible (E0382 for the literal form; the port's second free finds an empty slot).

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_00101257` | 0x00101257 | main | `main` |
| `FUN_001012a6` | 0x001012a6 | support_io | `io::print_line` |
| `FUN_001012c8` | 0x001012c8 | support_io | `io::print_wline` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_int_line` |
| `FUN_00101320` | 0x00101320 | support_io | `io::print_short_line` |
| `FUN_0010134b` | 0x0010134b | support_io | `io::print_float_line` |
| `FUN_00101382` | 0x00101382 | support_io | `io::print_long_line` |
| `FUN_001013ac` | 0x001013ac | support_io | `io::print_long_long_line` |
| `FUN_001013d6` | 0x001013d6 | support_io | `io::print_size_t_line` |
| `FUN_00101400` | 0x00101400 | support_io | `io::print_hex_char_line` |
| `FUN_0010142a` | 0x0010142a | support_io | `io::print_wchar_line` |
| `FUN_00101460` | 0x00101460 | support_io | `io::print_unsigned_line` |
| `FUN_00101487` | 0x00101487 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014b1` | 0x001014b1 | support_io | `io::print_double_line` |
| `FUN_001014de` | 0x001014de | support_io | `io::print_struct_line` |
| `FUN_00101510` | 0x00101510 | support_io | `io::print_bytes_line` |
| `FUN_00101572` | 0x00101572 | support_util | `io::decode_hex_chars` |
| `FUN_00101652` | 0x00101652 | support_util | `io::decode_hex_wchars` |
| `FUN_0010170d` | 0x0010170d | support_util | `io::global_returns_true` |
| `FUN_00101718` | 0x00101718 | support_util | `io::global_returns_false` |
| `FUN_00101723` | 0x00101723 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101741` | 0x00101741 | empty_stub | `io::empty_01` |
| `FUN_00101748` | 0x00101748 | empty_stub | `io::empty_02` |
| `FUN_0010174f` | 0x0010174f | empty_stub | `io::empty_03` |
| `FUN_00101756` | 0x00101756 | empty_stub | `io::empty_04` |
| `FUN_0010175d` | 0x0010175d | empty_stub | `io::empty_05` |
| `FUN_00101764` | 0x00101764 | empty_stub | `io::empty_06` |
| `FUN_0010176b` | 0x0010176b | empty_stub | `io::empty_07` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_08` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_09` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_10` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_11` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_12` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_13` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_14` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_15` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_16` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_17` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_18` |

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


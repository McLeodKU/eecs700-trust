# Recompilation notes: CWE416_Use_After_Free__malloc_free_char_06 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_00101288`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_00101209): under `MOV EAX,0x5; CMP EAX,0x5`, data = malloc(100), `memset(data,'A',99)`, data[99] = 0, `free(data)`; then (same guard) data is passed to the puts wrapper.

**How quantities were recovered from assembly.** malloc EDI 0x64; memset EDX 0x63, ESI 0x41; terminator at +0x63. Library calls were named by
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
Use after free (CWE-416): `puts` reads the freed chunk; glibc has overwritten its start with tcache metadata, so the original prints heap-pointer bytes and exits 0. In Rust `free` moves the block out of the `Option`, the wrapper receives `None` and prints nothing (C's `printLine(NULL)` path). Literal form (`drop` then use): E0382.

**Neutralized in Rust: yes.** The freed block cannot be reached after `free` (E0382 for the literal form; the port sees an empty slot and reads nothing).

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101209` | 0x00101209 | test_logic | `bad` |
| `FUN_00101288` | 0x00101288 | main | `main` |
| `FUN_001012d7` | 0x001012d7 | support_io | `io::print_line` |
| `FUN_001012f9` | 0x001012f9 | support_io | `io::print_wline` |
| `FUN_0010132a` | 0x0010132a | support_io | `io::print_int_line` |
| `FUN_00101351` | 0x00101351 | support_io | `io::print_short_line` |
| `FUN_0010137c` | 0x0010137c | support_io | `io::print_float_line` |
| `FUN_001013b3` | 0x001013b3 | support_io | `io::print_long_line` |
| `FUN_001013dd` | 0x001013dd | support_io | `io::print_long_long_line` |
| `FUN_00101407` | 0x00101407 | support_io | `io::print_size_t_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_hex_char_line` |
| `FUN_0010145b` | 0x0010145b | support_io | `io::print_wchar_line` |
| `FUN_00101491` | 0x00101491 | support_io | `io::print_unsigned_line` |
| `FUN_001014b8` | 0x001014b8 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e2` | 0x001014e2 | support_io | `io::print_double_line` |
| `FUN_0010150f` | 0x0010150f | support_io | `io::print_struct_line` |
| `FUN_00101541` | 0x00101541 | support_io | `io::print_bytes_line` |
| `FUN_001015a3` | 0x001015a3 | support_util | `io::decode_hex_chars` |
| `FUN_00101683` | 0x00101683 | support_util | `io::decode_hex_wchars` |
| `FUN_0010173e` | 0x0010173e | support_util | `io::global_returns_true` |
| `FUN_00101749` | 0x00101749 | support_util | `io::global_returns_false` |
| `FUN_00101754` | 0x00101754 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_01` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_02` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_03` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_04` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_05` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_06` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_07` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_08` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_09` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_10` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_11` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_12` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_13` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_14` |
| `FUN_001017d4` | 0x001017d4 | empty_stub | `io::empty_15` |
| `FUN_001017db` | 0x001017db | empty_stub | `io::empty_16` |
| `FUN_001017e2` | 0x001017e2 | empty_stub | `io::empty_17` |
| `FUN_001017e9` | 0x001017e9 | empty_stub | `io::empty_18` |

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


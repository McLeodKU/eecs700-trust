# Recompilation notes: CWE416_Use_After_Free__malloc_free_int64_t_05 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_0010128a`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011f9): if the .data global at 0x104078 (= 1) is non-zero, data = malloc(800), `data[i] = 5` for i <= 99 (64-bit stores), `free(data)`; then (same guard) data[0] is loaded and printed with the second "%ld" helper.

**How quantities were recovered from assembly.** malloc EDI 0x320 (800 = 100 x 8); stride 8 (`RAX*0x8`, qword stores); loop `CMP ..,0x63; JBE`. Library calls were named by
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
Use after free (CWE-416): the original reads data[0] from the freed chunk (tcache metadata) and prints it. In Rust the block has been moved out at `free`; dereferencing the empty `Option` with `expect` panics. Literal form: E0382.

**Neutralized in Rust: yes.** The freed block cannot be reached after `free`: the literal form is rejected (E0382) and the port's access to the empty slot panics instead of reading freed memory.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011f9` | 0x001011f9 | test_logic | `bad` |
| `FUN_0010128a` | 0x0010128a | main | `main` |
| `FUN_001012d9` | 0x001012d9 | support_io | `io::print_line` |
| `FUN_001012fb` | 0x001012fb | support_io | `io::print_wline` |
| `FUN_0010132c` | 0x0010132c | support_io | `io::print_int_line` |
| `FUN_00101353` | 0x00101353 | support_io | `io::print_short_line` |
| `FUN_0010137e` | 0x0010137e | support_io | `io::print_float_line` |
| `FUN_001013b5` | 0x001013b5 | support_io | `io::print_long_line` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_long_long_line` |
| `FUN_00101409` | 0x00101409 | support_io | `io::print_size_t_line` |
| `FUN_00101433` | 0x00101433 | support_io | `io::print_hex_char_line` |
| `FUN_0010145d` | 0x0010145d | support_io | `io::print_wchar_line` |
| `FUN_00101493` | 0x00101493 | support_io | `io::print_unsigned_line` |
| `FUN_001014ba` | 0x001014ba | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014e4` | 0x001014e4 | support_io | `io::print_double_line` |
| `FUN_00101511` | 0x00101511 | support_io | `io::print_struct_line` |
| `FUN_00101543` | 0x00101543 | support_io | `io::print_bytes_line` |
| `FUN_001015a5` | 0x001015a5 | support_util | `io::decode_hex_chars` |
| `FUN_00101685` | 0x00101685 | support_util | `io::decode_hex_wchars` |
| `FUN_00101740` | 0x00101740 | support_util | `io::global_returns_true` |
| `FUN_0010174b` | 0x0010174b | support_util | `io::global_returns_false` |
| `FUN_00101756` | 0x00101756 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101774` | 0x00101774 | empty_stub | `io::empty_01` |
| `FUN_0010177b` | 0x0010177b | empty_stub | `io::empty_02` |
| `FUN_00101782` | 0x00101782 | empty_stub | `io::empty_03` |
| `FUN_00101789` | 0x00101789 | empty_stub | `io::empty_04` |
| `FUN_00101790` | 0x00101790 | empty_stub | `io::empty_05` |
| `FUN_00101797` | 0x00101797 | empty_stub | `io::empty_06` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_07` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_08` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_09` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_10` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_11` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_12` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_13` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_14` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_15` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_16` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_17` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_18` |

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


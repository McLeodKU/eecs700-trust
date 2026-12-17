# Recompilation notes: CWE124_Buffer_Underwrite__CWE839_negative_08 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_0010126c`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011df): data = -1, set to -5 when `static_returns_true()`; then a ten-int stack array is zeroed and, if `data <= 9` (upper bound only, `JG`), `buffer[data] = 1` and the ten ints are printed; otherwise the .rodata string "ERROR: Array index is negative." is printed.

**How quantities were recovered from assembly.** constants 0xffffffff / 0xfffffffb (-1 / -5); `CMP ..,0x9; JG`; CDQE + `[RBP + RAX*4 - 0x30]`. Library calls were named by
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
Stack underwrite: `buffer[-5] = 1` writes 20 bytes below the array. In Rust `-5 as usize` is a huge index; the bounds check panics.

**Neutralized in Rust: yes.** The negative index becomes an out-of-range `usize` index and the bounds check panics before the write.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011c9` | 0x001011c9 | test_util | `static_returns_true` |
| `FUN_001011d4` | 0x001011d4 | test_util | `static_returns_false` |
| `FUN_001011df` | 0x001011df | test_logic | `bad` |
| `FUN_0010126c` | 0x0010126c | main | `main` |
| `FUN_001012bb` | 0x001012bb | support_io | `io::print_line` |
| `FUN_001012dd` | 0x001012dd | support_io | `io::print_wline` |
| `FUN_0010130e` | 0x0010130e | support_io | `io::print_int_line` |
| `FUN_00101335` | 0x00101335 | support_io | `io::print_short_line` |
| `FUN_00101360` | 0x00101360 | support_io | `io::print_float_line` |
| `FUN_00101397` | 0x00101397 | support_io | `io::print_long_line` |
| `FUN_001013c1` | 0x001013c1 | support_io | `io::print_long_long_line` |
| `FUN_001013eb` | 0x001013eb | support_io | `io::print_size_t_line` |
| `FUN_00101415` | 0x00101415 | support_io | `io::print_hex_char_line` |
| `FUN_0010143f` | 0x0010143f | support_io | `io::print_wchar_line` |
| `FUN_00101475` | 0x00101475 | support_io | `io::print_unsigned_line` |
| `FUN_0010149c` | 0x0010149c | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_001014c6` | 0x001014c6 | support_io | `io::print_double_line` |
| `FUN_001014f3` | 0x001014f3 | support_io | `io::print_struct_line` |
| `FUN_00101525` | 0x00101525 | support_io | `io::print_bytes_line` |
| `FUN_00101587` | 0x00101587 | support_util | `io::decode_hex_chars` |
| `FUN_00101667` | 0x00101667 | support_util | `io::decode_hex_wchars` |
| `FUN_00101722` | 0x00101722 | support_util | `io::global_returns_true` |
| `FUN_0010172d` | 0x0010172d | support_util | `io::global_returns_false` |
| `FUN_00101738` | 0x00101738 | support_util | `io::global_returns_true_or_false` |
| `FUN_00101756` | 0x00101756 | empty_stub | `io::empty_01` |
| `FUN_0010175d` | 0x0010175d | empty_stub | `io::empty_02` |
| `FUN_00101764` | 0x00101764 | empty_stub | `io::empty_03` |
| `FUN_0010176b` | 0x0010176b | empty_stub | `io::empty_04` |
| `FUN_00101772` | 0x00101772 | empty_stub | `io::empty_05` |
| `FUN_00101779` | 0x00101779 | empty_stub | `io::empty_06` |
| `FUN_00101780` | 0x00101780 | empty_stub | `io::empty_07` |
| `FUN_00101787` | 0x00101787 | empty_stub | `io::empty_08` |
| `FUN_0010178e` | 0x0010178e | empty_stub | `io::empty_09` |
| `FUN_00101795` | 0x00101795 | empty_stub | `io::empty_10` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_11` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_12` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_13` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_14` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_15` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_16` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_17` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_18` |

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


# Recompilation notes: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012cf`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011d9): two `alloca` blocks; if the .rodata constant at 0x102090 (= 5) equals 5, data = first block and data[0] = 0. A 10-char 'A' string is built on the stack and copied byte by byte for `i < strlen(source) + 1` (11 bytes) into data, which is printed with the puts wrapper.

**How quantities were recovered from assembly.** alloca sizes from the rounding sequences `(0x10-1 + 0x12)/16*16` and `... + 0x13`: GCC's `n + 8` form => alloca(10) and alloca(11); the source string from the overlapping stores `qword 0x4141414141414141 @[RBP-0x33]` and `dword 0x00414141 @[RBP-0x2c]` => 10 'A' + NUL; loop bound `strlen + 1` (`ADD RAX,0x1; CMP; JC`). Library calls were named by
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
Off-by-one stack overflow: 11 bytes into a 10-byte alloca block. In Rust the destination is a 10-byte `Vec<u8>`; the 11th indexed store (`data[10]`) panics.

**Neutralized in Rust: yes.** The off-by-one store is a bounds-checked index that panics at i == 10.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011d9` | 0x001011d9 | test_logic | `bad` |
| `FUN_001012cf` | 0x001012cf | main | `main` |
| `FUN_0010131e` | 0x0010131e | support_io | `io::print_line` |
| `FUN_00101340` | 0x00101340 | support_io | `io::print_wline` |
| `FUN_00101371` | 0x00101371 | support_io | `io::print_int_line` |
| `FUN_00101398` | 0x00101398 | support_io | `io::print_short_line` |
| `FUN_001013c3` | 0x001013c3 | support_io | `io::print_float_line` |
| `FUN_001013fa` | 0x001013fa | support_io | `io::print_long_line` |
| `FUN_00101424` | 0x00101424 | support_io | `io::print_long_long_line` |
| `FUN_0010144e` | 0x0010144e | support_io | `io::print_size_t_line` |
| `FUN_00101478` | 0x00101478 | support_io | `io::print_hex_char_line` |
| `FUN_001014a2` | 0x001014a2 | support_io | `io::print_wchar_line` |
| `FUN_001014d8` | 0x001014d8 | support_io | `io::print_unsigned_line` |
| `FUN_001014ff` | 0x001014ff | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_00101529` | 0x00101529 | support_io | `io::print_double_line` |
| `FUN_00101556` | 0x00101556 | support_io | `io::print_struct_line` |
| `FUN_00101588` | 0x00101588 | support_io | `io::print_bytes_line` |
| `FUN_001015ea` | 0x001015ea | support_util | `io::decode_hex_chars` |
| `FUN_001016ca` | 0x001016ca | support_util | `io::decode_hex_wchars` |
| `FUN_00101785` | 0x00101785 | support_util | `io::global_returns_true` |
| `FUN_00101790` | 0x00101790 | support_util | `io::global_returns_false` |
| `FUN_0010179b` | 0x0010179b | support_util | `io::global_returns_true_or_false` |
| `FUN_001017b9` | 0x001017b9 | empty_stub | `io::empty_01` |
| `FUN_001017c0` | 0x001017c0 | empty_stub | `io::empty_02` |
| `FUN_001017c7` | 0x001017c7 | empty_stub | `io::empty_03` |
| `FUN_001017ce` | 0x001017ce | empty_stub | `io::empty_04` |
| `FUN_001017d5` | 0x001017d5 | empty_stub | `io::empty_05` |
| `FUN_001017dc` | 0x001017dc | empty_stub | `io::empty_06` |
| `FUN_001017e3` | 0x001017e3 | empty_stub | `io::empty_07` |
| `FUN_001017ea` | 0x001017ea | empty_stub | `io::empty_08` |
| `FUN_001017f1` | 0x001017f1 | empty_stub | `io::empty_09` |
| `FUN_001017f8` | 0x001017f8 | empty_stub | `io::empty_10` |
| `FUN_001017ff` | 0x001017ff | empty_stub | `io::empty_11` |
| `FUN_00101806` | 0x00101806 | empty_stub | `io::empty_12` |
| `FUN_0010180d` | 0x0010180d | empty_stub | `io::empty_13` |
| `FUN_00101814` | 0x00101814 | empty_stub | `io::empty_14` |
| `FUN_0010181b` | 0x0010181b | empty_stub | `io::empty_15` |
| `FUN_00101822` | 0x00101822 | empty_stub | `io::empty_16` |
| `FUN_00101829` | 0x00101829 | empty_stub | `io::empty_17` |
| `FUN_00101830` | 0x00101830 | empty_stub | `io::empty_18` |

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
The `n + 8` alloca inference is a GCC code-generation pattern, not visible as a literal size.

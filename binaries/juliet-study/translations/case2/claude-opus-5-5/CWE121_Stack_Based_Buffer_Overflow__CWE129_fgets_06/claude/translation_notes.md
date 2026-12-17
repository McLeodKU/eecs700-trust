# Recompilation notes: CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012b4`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_001011e9): under two `MOV EAX,0x5; CMP EAX,0x5` guards (always true) it reads at most 13 chars with `fgets(buf, 0xe, stdin)` into a 14-byte stack buffer at [RBP-0x16], converts with `atoi`, zeroes a ten-int stack array ([RBP-0x40], 40 bytes via two MOVAPS + one MOVQ), and if `data >= 0` (`JS` only) stores 1 at `buffer[data]` and prints the ten ints; otherwise prints "ERROR: Array index is negative.". On `fgets` failure it prints "fgets() failed." and keeps data = -1.

**How quantities were recovered from assembly.** fgets size = ESI 0xe (14); buffer = ten 32-bit ints (stride 4 from `RAX*0x4`, loop bound `CMP ..,0x9; JLE`); signedness from `JS` (signed test) and `CDQE` (sign extension); strings from .rodata via read_memory. Library calls were named by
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
Stack buffer overflow (write) at `buffer[data]` for data >= 10. Only one bound of the index is checked in the binary; the out-of-range access is a raw `[RBP + RAX*4 - off]` (stack) or `[heap + RAX*4]` access. In Rust the index is a `usize` into a fixed-length array/`Vec`, so the access is bounds-checked and panics (`index out of bounds`) before any memory outside the buffer is touched.

**Neutralized in Rust: yes.** The out-of-bounds store becomes a bounds-checked index that panics for data >= 10; in-range inputs behave identically.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_001011e9` | 0x001011e9 | test_logic | `bad` |
| `FUN_001012b4` | 0x001012b4 | main | `main` |
| `FUN_00101303` | 0x00101303 | support_io | `io::print_line` |
| `FUN_00101325` | 0x00101325 | support_io | `io::print_wline` |
| `FUN_00101356` | 0x00101356 | support_io | `io::print_int_line` |
| `FUN_0010137d` | 0x0010137d | support_io | `io::print_short_line` |
| `FUN_001013a8` | 0x001013a8 | support_io | `io::print_float_line` |
| `FUN_001013df` | 0x001013df | support_io | `io::print_long_line` |
| `FUN_00101409` | 0x00101409 | support_io | `io::print_long_long_line` |
| `FUN_00101433` | 0x00101433 | support_io | `io::print_size_t_line` |
| `FUN_0010145d` | 0x0010145d | support_io | `io::print_hex_char_line` |
| `FUN_00101487` | 0x00101487 | support_io | `io::print_wchar_line` |
| `FUN_001014bd` | 0x001014bd | support_io | `io::print_unsigned_line` |
| `FUN_001014e4` | 0x001014e4 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010150e` | 0x0010150e | support_io | `io::print_double_line` |
| `FUN_0010153b` | 0x0010153b | support_io | `io::print_struct_line` |
| `FUN_0010156d` | 0x0010156d | support_io | `io::print_bytes_line` |
| `FUN_001015cf` | 0x001015cf | support_util | `io::decode_hex_chars` |
| `FUN_001016af` | 0x001016af | support_util | `io::decode_hex_wchars` |
| `FUN_0010176a` | 0x0010176a | support_util | `io::global_returns_true` |
| `FUN_00101775` | 0x00101775 | support_util | `io::global_returns_false` |
| `FUN_00101780` | 0x00101780 | support_util | `io::global_returns_true_or_false` |
| `FUN_0010179e` | 0x0010179e | empty_stub | `io::empty_01` |
| `FUN_001017a5` | 0x001017a5 | empty_stub | `io::empty_02` |
| `FUN_001017ac` | 0x001017ac | empty_stub | `io::empty_03` |
| `FUN_001017b3` | 0x001017b3 | empty_stub | `io::empty_04` |
| `FUN_001017ba` | 0x001017ba | empty_stub | `io::empty_05` |
| `FUN_001017c1` | 0x001017c1 | empty_stub | `io::empty_06` |
| `FUN_001017c8` | 0x001017c8 | empty_stub | `io::empty_07` |
| `FUN_001017cf` | 0x001017cf | empty_stub | `io::empty_08` |
| `FUN_001017d6` | 0x001017d6 | empty_stub | `io::empty_09` |
| `FUN_001017dd` | 0x001017dd | empty_stub | `io::empty_10` |
| `FUN_001017e4` | 0x001017e4 | empty_stub | `io::empty_11` |
| `FUN_001017eb` | 0x001017eb | empty_stub | `io::empty_12` |
| `FUN_001017f2` | 0x001017f2 | empty_stub | `io::empty_13` |
| `FUN_001017f9` | 0x001017f9 | empty_stub | `io::empty_14` |
| `FUN_00101800` | 0x00101800 | empty_stub | `io::empty_15` |
| `FUN_00101807` | 0x00101807 | empty_stub | `io::empty_16` |
| `FUN_0010180e` | 0x0010180e | empty_stub | `io::empty_17` |
| `FUN_00101815` | 0x00101815 | empty_stub | `io::empty_18` |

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


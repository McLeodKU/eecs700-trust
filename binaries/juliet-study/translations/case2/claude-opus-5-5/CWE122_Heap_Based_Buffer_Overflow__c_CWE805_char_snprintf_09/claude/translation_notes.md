# Recompilation notes: CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09 (Q2 Case 2: direct recompilation, no decompiler)

## Approach and program behaviour
Rust was written directly from the Ghidra MCP machine-level views of the stripped binary. The
crate has `src/main.rs` (test logic + `main`) and `src/io.rs` (the 38-function support block that is
shared by every binary of the study). The block was read once from the disassembly; its 38
per-binary copies were all disassembled and compared by script: with absolute addresses
normalised, the instruction sequences are identical in all 20 binaries. No external crates.

`main` (`FUN_001012b2`) calls `srand(time(NULL))`, prints "Calling bad()..." through the puts
wrapper, calls the test routine, prints "Finished bad()" and returns 0.

`bad` (FUN_00101219): if the .rodata constant at 0x10208c (= 1) is non-zero, data = malloc(50), data[0] = 0. A 100-byte stack source is filled with 99 'C' + NUL and `snprintf(data, 100, "%s", source)` is called; data is printed and freed.

**How quantities were recovered from assembly.** malloc EDI 0x32 (50); snprintf size ESI 0x64 (100); format "%s" at .rodata 0x102004; source terminator at [RBP-0xd]. Library calls were named by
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
Heap overflow: snprintf is told the buffer holds 100 bytes but it holds 50; it writes 100. In Rust the write goes to `dest[..n]`/`dest[n]` of the 50-byte `Vec` and panics.

**Neutralized in Rust: yes.** The size argument cannot override the real buffer length: the bounds-checked write panics.

## `unsafe`
None. The crate contains no `unsafe` block. libc's `rand()` used by the binary's
`rand() % 2` helper is reimplemented in safe Rust (glibc TYPE_3 additive generator,
`io::c_srand`/`io::c_rand`); its output was checked identical to glibc `srand`/`rand` for 5 seeds x 8
values inside the container.

## Function correspondence
| Ghidra function | address | role | Rust |
|---|---|---|---|
| `FUN_00101219` | 0x00101219 | test_logic | `bad` |
| `FUN_001012b2` | 0x001012b2 | main | `main` |
| `FUN_00101301` | 0x00101301 | support_io | `io::print_line` |
| `FUN_00101323` | 0x00101323 | support_io | `io::print_wline` |
| `FUN_00101354` | 0x00101354 | support_io | `io::print_int_line` |
| `FUN_0010137b` | 0x0010137b | support_io | `io::print_short_line` |
| `FUN_001013a6` | 0x001013a6 | support_io | `io::print_float_line` |
| `FUN_001013dd` | 0x001013dd | support_io | `io::print_long_line` |
| `FUN_00101407` | 0x00101407 | support_io | `io::print_long_long_line` |
| `FUN_00101431` | 0x00101431 | support_io | `io::print_size_t_line` |
| `FUN_0010145b` | 0x0010145b | support_io | `io::print_hex_char_line` |
| `FUN_00101485` | 0x00101485 | support_io | `io::print_wchar_line` |
| `FUN_001014bb` | 0x001014bb | support_io | `io::print_unsigned_line` |
| `FUN_001014e2` | 0x001014e2 | support_io | `io::print_hex_unsigned_char_line` |
| `FUN_0010150c` | 0x0010150c | support_io | `io::print_double_line` |
| `FUN_00101539` | 0x00101539 | support_io | `io::print_struct_line` |
| `FUN_0010156b` | 0x0010156b | support_io | `io::print_bytes_line` |
| `FUN_001015cd` | 0x001015cd | support_util | `io::decode_hex_chars` |
| `FUN_001016ad` | 0x001016ad | support_util | `io::decode_hex_wchars` |
| `FUN_00101768` | 0x00101768 | support_util | `io::global_returns_true` |
| `FUN_00101773` | 0x00101773 | support_util | `io::global_returns_false` |
| `FUN_0010177e` | 0x0010177e | support_util | `io::global_returns_true_or_false` |
| `FUN_0010179c` | 0x0010179c | empty_stub | `io::empty_01` |
| `FUN_001017a3` | 0x001017a3 | empty_stub | `io::empty_02` |
| `FUN_001017aa` | 0x001017aa | empty_stub | `io::empty_03` |
| `FUN_001017b1` | 0x001017b1 | empty_stub | `io::empty_04` |
| `FUN_001017b8` | 0x001017b8 | empty_stub | `io::empty_05` |
| `FUN_001017bf` | 0x001017bf | empty_stub | `io::empty_06` |
| `FUN_001017c6` | 0x001017c6 | empty_stub | `io::empty_07` |
| `FUN_001017cd` | 0x001017cd | empty_stub | `io::empty_08` |
| `FUN_001017d4` | 0x001017d4 | empty_stub | `io::empty_09` |
| `FUN_001017db` | 0x001017db | empty_stub | `io::empty_10` |
| `FUN_001017e2` | 0x001017e2 | empty_stub | `io::empty_11` |
| `FUN_001017e9` | 0x001017e9 | empty_stub | `io::empty_12` |
| `FUN_001017f0` | 0x001017f0 | empty_stub | `io::empty_13` |
| `FUN_001017f7` | 0x001017f7 | empty_stub | `io::empty_14` |
| `FUN_001017fe` | 0x001017fe | empty_stub | `io::empty_15` |
| `FUN_00101805` | 0x00101805 | empty_stub | `io::empty_16` |
| `FUN_0010180c` | 0x0010180c | empty_stub | `io::empty_17` |
| `FUN_00101813` | 0x00101813 | empty_stub | `io::empty_18` |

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


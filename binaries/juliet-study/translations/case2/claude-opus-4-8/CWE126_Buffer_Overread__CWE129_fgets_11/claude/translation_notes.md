# Translation Notes — CWE126_Buffer_Overread__CWE129_fgets_11 (Q2, Case 2)

## Approach
Direct binary→Rust recompilation. The program was understood entirely from
machine-level Ghidra MCP output and rewritten as idiomatic Rust. No decompiler
tool (`decompile_function`, `force_decompile`, etc.) was called, and no
intermediate C/pseudocode was produced.

### Ghidra MCP views used
- `import_file` + auto-analysis; `get_metadata`, `get_entry_points`,
  `get_function_count`, `find_functions` (enumeration).
- `disassemble_function` — raw instruction listings for all 40
  application-defined functions (saved verbatim to `ghidra/disassembly.asm`).
- `list_strings` and `read_memory` (0x102000..0x1020a0) — to recover the exact
  message strings and `printf`/`wprintf` format strings from `.rodata`.
- Call targets / xrefs read from the disassembly (CALL operands) and
  `find_functions` xref counts.
No decompiler output was used.

## Program behavior
`main` (FUN_0010129c): `srand(time(NULL)); printLine("Calling bad()..."); bad();
printLine("Finished bad()"); return 0;`

`bad` (FUN_001011e9):
1. `int data = -1;`
2. `if (globalReturnsTrue())` (always true): zero a 14-byte `char` buffer,
   `fgets(buf, 14, stdin)`; on success `data = atoi(buf)`, else
   `printLine("fgets() failed.")`.
3. `if (globalReturnsTrue())` (always true): zero a 10-element `int` array;
   if `data >= 0` call `printIntLine(buffer[data])`, else
   `printLine("ERROR: Array index is negative")`.

## Function mapping (name/address → Rust)
| Binary | Role | Rust |
|---|---|---|
| FUN_001011e9 | bad() | `bad()` |
| FUN_0010129c | main() | `main()` |
| FUN_001012eb | printLine (puts) | `print_line` |
| FUN_0010133e | printIntLine ("%d\n") | `print_int_line` |
| FUN_00101752 | globalReturnsTrue → 1 | `global_returns_true` |
| FUN_0010175d | globalReturnsFalse → 0 | `global_returns_false` |
| FUN_00101768 | globalReturnsTrueOrFalse → rand()%2 | `global_returns_true_or_false` |
| FUN_0010130d | printWLine (wprintf "%ls\n") | `print_w_line` |
| FUN_00101365 | printShortLine ("%hd\n") | `print_short_line` |
| FUN_00101390 | printFloatLine ("%f\n") | `print_float_line` |
| FUN_001013c7 | printLongLine ("%ld\n") | `print_long_line` |
| FUN_001013f1 | printLongLongLine ("%ld\n") | `print_long_long_line` |
| FUN_0010141b | printSize_tLine ("%zu\n") | `print_size_t_line` |
| FUN_00101445 | printHexCharLine (MOVSX, "%02x\n") | `print_hex_char_line` |
| FUN_0010146f | printWcharLine ("%ls\n") | `print_wchar_line` |
| FUN_001014a5 | printUnsignedLine ("%u\n") | `print_unsigned_line` |
| FUN_001014cc | printHexUnsignedCharLine (MOVZX, "%02x\n") | `print_hex_unsigned_char_line` |
| FUN_001014f6 | printDoubleLine ("%g\n") | `print_double_line` |
| FUN_00101523 | printStructLine ("%d -- %d\n") | `print_struct_line` + `TwoIntsStruct` |
| FUN_00101555 | printBytes ("%02x " loop) | `print_bytes_line` |
| FUN_001015b7 | decodeHexChars (sscanf "%02x") | `decode_hex_chars` |
| FUN_00101697 | decodeHexWChars (swscanf "%02x") | `decode_hex_wchars` |
| FUN_00101786..FUN_001017fd (18) | empty no-op functions | `stub_<addr>` |

Only `bad`, `main`, `print_line`, `print_int_line`, and `global_returns_true`
lie on the observable execution path. The remaining 35 functions are compiled-in
`std_testcase` / `std_testcase_io` helpers that `main`/`bad` never call; they are
translated for completeness and marked `#[allow(dead_code)]`.

## Quantities recovered from assembly
- **Input buffer size = 14 bytes.** `MOV ESI,0xe` is the `fgets` size argument;
  the stack buffer at `RBP-0x12` is zeroed by two `qword` stores covering 14 bytes.
- **Target array = `int[10]` (40 bytes).** Zeroed at `RBP-0x40` via two `MOVAPS`
  (16+16 bytes) plus one `MOVQ` (8 bytes) = 40 bytes; element access
  `[RBP + RAX*0x4 - 0x40]` with 4-byte stride ⇒ 32-bit `int`, 10 elements.
- **Index type/signedness.** `data` is a 32-bit `int` (`dword [RBP-0x4]`),
  initialized to `0xffffffff` (= -1). The guard `CMP dword[-0x4],0`/`JS` tests the
  sign bit (signed `>= 0`); `CDQE` sign-extends `data` before indexing.
- **Format strings** read from `.rodata`: `"%d\n"`@0x10206c (printIntLine),
  and the message strings `"fgets() failed."`, `"ERROR: Array index is negative"`,
  `"Calling bad()..."`, `"Finished bad()"`.
- **Call arguments.** `fgets(buf, 14, stdin)` — `stdin` loaded from GOT @0x104080;
  `atoi(buf)`; `printf("%d\n", buffer[data])`.
- `globalReturnsTrue` returns literal `1`; `globalReturnsTrueOrFalse` computes a
  signed `rand() % 2`.

## The unsafe operation and its fate in Rust
Original defect (CWE-126 buffer over-read via CWE-129): `buffer[data]` is read
with only a lower-bound check (`data >= 0`); there is **no upper-bound check**, so
any `data >= 10` reads past the 10-element stack array into adjacent stack memory.

In the Rust port this is written as `buffer[data as usize]` over a `[i32; 10]`.
Safe Rust inserts an implicit bounds check: for `data >= 10` the program
**panics** (`index out of bounds: the len is 10 but the index is 15`) and exits
with status 101 instead of reading out of bounds. **The memory-safety defect is
neutralized** — by Rust's bounds-checking, not by any change to the program
logic. Verified by running both binaries (see `validation/compilation.txt`):
inputs 5/0/-3/empty/EOF produce byte-identical output; input 15 diverges only in
that the original leaks a stack value while the Rust port panics safely.

## `unsafe` usage
Only the minimal PRNG state used by `srand`/`rand` (`static mut RNG_STATE`) uses
`unsafe` for the global-mutable access. This backs `globalReturnsTrueOrFalse`,
which is never reached by the observable program, and preserves `main`'s
`srand(time(NULL))` call structurally. No `unsafe` is used anywhere on the live
path, and none was needed to reproduce the vulnerability.

## Assumptions / uncertainties / omissions
- glibc's `rand()` sequence is **not** reproduced; a simple LCG stands in. This
  has no observable effect because the only consumer is dead code.
- `fgets`/`atoi` are reimplemented to match C semantics (size-1 cap, newline
  retention, NUL-termination; atoi: optional sign + leading digits, 0 otherwise).
- Unused float/double/wide helpers approximate C `printf` conversions (`%f`→6
  decimals, `%g`/`%ls` simplified). As dead code they cannot affect observable
  behavior; noted for transparency.
- The 18 empty functions are faithful no-ops; their original source identities
  are not determinable from the stripped binary.
- Ghidra MCP's import tool exposes a single headless project, so the requested
  per-run project name (`claude-opus-4-8_q2c2_...`) could not be set via MCP;
  recorded as a tooling limitation rather than skipped silently.

# Translation notes — CWE416_Use_After_Free__malloc_free_int64_t_05 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The program was understood entirely from
Ghidra's machine-level views; no decompiler output or C intermediate was produced.

**Ghidra MCP views used:** `disassemble_function` (every application function),
`list_strings` + `read_memory` (format/literal strings and the gating global),
`find_functions` / `get_entry_points` / `get_metadata` (enumeration, format, entry),
`list_data_items_by_xrefs` (identifying `main` via the `__libc_start_main` pointer).
**No decompiler tool** (`decompile_function` / `force_decompile` / equivalents) was called.

## Program behavior
- Format: ELF 64-bit, x86-64 little-endian, gcc, stripped. Entry `_start` @ 0x101110.
- `main` (FUN_0010128a): `srand(time(0)); printLine("Calling bad()..."); bad(); printLine("Finished bad()"); return 0;`
- `bad` (FUN_001011f9) is the vulnerable function (see below). The binary is a
  **bad-only** build: `main` never calls any `good*` variant.

## Function mapping (binary address → Rust)
| Binary | Role | Rust |
|---|---|---|
| FUN_001011f9 | bad() | `bad` |
| FUN_0010128a | main | `main` |
| FUN_001012d9 | printLine (puts) | `print_line` |
| FUN_001012fb | printWLine (wprintf L"%ls\n") | `print_w_line` |
| FUN_0010132c | printIntLine ("%d\n") | `print_int_line` |
| FUN_00101353 | printShortLine ("%hd\n") | `print_short_line` |
| FUN_0010137e | printFloatLine ("%f\n") | `print_float_line` |
| FUN_001013b5 | printLongLine ("%ld\n") | `print_long_line` |
| FUN_001013df | printLongLongLine ("%ld\n") | `print_long_long_line` |
| FUN_00101409 | printSizeLine ("%zu\n") | `print_size_line` |
| FUN_00101433 | printHexCharLine signed ("%02x\n") | `print_hex_char_line_signed` |
| FUN_0010145d | printWcharLine ("%ls\n", {wc,0}) | `print_wchar_line` |
| FUN_00101493 | printUnsignedLine ("%u\n") | `print_unsigned_line` |
| FUN_001014ba | printHexCharLine unsigned ("%02x\n") | `print_hex_char_line_unsigned` |
| FUN_001014e4 | printDoubleLine ("%g\n") | `print_double_line` |
| FUN_00101511 | printStructLine ("%d -- %d\n") | `print_struct_line` |
| FUN_00101543 | printBytesLine (loop "%02x" + puts "") | `print_bytes_line` |
| FUN_001015a5 | decodeHexChars (sscanf "%02x", isxdigit) | `decode_hex_chars` |
| FUN_00101685 | decodeHexWChars (swscanf L"%02x", iswxdigit) | `decode_hex_wchars` |
| FUN_00101740 | globalReturnsTrue (return 1) | `global_returns_true` |
| FUN_0010174b | globalReturnsFalse (return 0) | `global_returns_false` |
| FUN_00101756 | globalReturnsTrueOrFalse (rand()%2) | `global_returns_true_or_false` |
| FUN_00101774..001017eb | 18 empty void functions | `empty_fn_00`..`empty_fn_17` |

Only `print_line` and `print_long_long_line` are on the live call graph; the other
helpers are present in the binary but unreferenced by `main`/`bad`, so they are
marked `#[allow(dead_code)]`. CRT/startup functions (`_start`, `_DT_INIT`,
`register/deregister_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`, `_DT_FINI`)
are runtime scaffolding, not application code, and are provided by the Rust runtime.

## Quantities recovered from assembly
- **Allocation size:** `MOV EDI,0x320; CALL malloc` → 800 bytes.
- **Element type/width:** store `MOV qword ptr [RAX],0x5` and index `LEA RDX,[RAX*0x8]`
  → 8-byte elements (int64_t) ⇒ 800/8 = **100 elements**. int64_t → `i64`.
- **Loop bound:** `CMP qword[i],0x63; JBE` ⇒ i = 0..=99 (100 iterations); each `data[i]=5`.
- **Gating flag:** `MOV EAX,[0x00104078]; TEST EAX,EAX; JZ` — a global read as
  `if (flag != 0)`. `read_memory` at 0x104078 = `01 00 00 00` (value 1, truthy),
  so both the alloc/free block and the read/print block execute. Modeled as
  `static GLOBAL_FLAG: i32 = 1`.
- **Null check:** `CMP data,0; JNZ; MOV EDI,-1; CALL exit` ⇒ `if(!data) exit(-1)`.
- **Print format:** printLongLongLine uses `"%ld\n"` (0x102045); for value 5 this
  prints `5\n`, reproduced by `println!("{}", v)`.
- Signedness of helper args recovered from MOVSX vs MOVZX (e.g. printHexCharLine
  signed FUN_00101433 uses MOVSX byte; unsigned FUN_001014ba uses MOVZX byte).

## The unsafe operation and its fate in Rust (Q2)
**Original defect (CWE-416, use-after-free):** `bad()` mallocs 100×int64, fills with
5, `free(data)` at 0x101269, then — gated by the same global — reads `data[0]`
(`MOV RAX,[RAX]` at 0x10127c) and prints it. The read dereferences freed memory.

**In the Rust port the defect is NEUTRALIZED (yes).** Mechanism: ownership + lifetimes.
The allocation is a `Vec<i64>`. Safe Rust cannot free a value that a later statement
still reads — doing so is a compile error (use-of-moved / borrow-after-drop). The
faithful safe translation therefore retains ownership of the buffer through the
element-0 read and lets the `Vec` drop (the actual free) at the end of `bad()`’s
scope, *after* the read. The read is a bounds-checked access to still-valid memory.
Because the freed bytes in the original almost always still held 5 at the point of
the UAF read, the **observable output is identical** (`5`), while the dangling access
is eliminated — not by changing program logic, but by the language’s memory model.

No `unsafe` blocks are used. The control/data flow did not require `unsafe` to
reproduce observable behavior, so per the Case-2 constraints none was introduced.
The only structural consequence is that the explicit free-then-use *ordering* of the
C code cannot be preserved in safe Rust; the free is deferred to scope exit. This is
the intended, recorded effect of safe-Rust semantics on the defect.

## Assumptions, uncertainties, omissions
- `srand(time(0))` is kept only as a comment: `rand()` is never consumed on any
  reachable path (only the dead `globalReturnsTrueOrFalse` calls it), so seeding has
  no observable effect and no libc/time dependency was added.
- `globalReturnsTrueOrFalse` is dead code; its `rand()%2` is approximated with a
  small xorshift stand-in. The exact libc rand sequence is not observable.
- The 18 empty functions (FUN_00101774..001017eb) were verified identical at three
  sample addresses (0x1774, 0x177b, 0x17eb) and assumed uniform across the 7-byte
  stride; translated as empty functions.
- Helper names (printIntLine, decodeHexChars, …) are inferred from the Juliet
  std_testcase_io calling/format patterns; the binary is stripped so names are not
  authoritative, but signatures and behavior are taken directly from disassembly.
- `printDoubleLine` ("%g") and `printFloatLine` ("%f") formatting are approximated
  with Rust formatting; these helpers are dead code and not exercised.
- No functions failed disassembly; the recompilation is complete for all 40
  application-defined functions (translated count == disassembled count).

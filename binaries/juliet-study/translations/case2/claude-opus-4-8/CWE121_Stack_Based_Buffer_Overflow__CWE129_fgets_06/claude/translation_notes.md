# Translation notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The stripped ELF was imported and analyzed
with the Ghidra MCP server, then read exclusively through **machine-level
views**. No decompiler tool was called and no intermediate C/pseudocode was
produced.

Ghidra MCP views used:
- `disassemble_function` — per-function instruction listings (the sole basis for
  the logic; saved verbatim to `ghidra/disassembly.asm`).
- `list_strings` + `read_memory` — rodata literals and printf/scanf format
  strings.
- `find_functions`, `get_entry_points`, `get_metadata`, `get_function_count` —
  enumeration, entry point, architecture.
Explicitly **not** used: `decompile_function` or any decompiler/pseudocode tool.

## Program behavior (recovered from assembly)
`entry` (_start) passes `FUN_001012b4` to `__libc_start_main`, so that is `main`.

- **main — FUN_001012b4:** `srand(time(NULL))`; `printLine("Calling bad()...")`
  (string @0x102040); `bad()`; `printLine("Finished bad()")` (@0x102051);
  `return 0`.
- **bad — FUN_001011e9:**
  1. `int data = -1;` (`MOV [RBP-0x4], 0xffffffff`).
  2. Guard `MOV EAX,5; CMP EAX,5; JNZ` — a constant-true `if(5==5)`.
  3. 14-byte stack input buffer at `RBP-0x16`, zeroed by two 8-byte stores, then
     `fgets(buf, 0xE, stdin)` — `ESI=0xe=14`, `stdin` loaded from `0x104080`.
  4. If `fgets` != NULL: `data = atoi(buf)`; else
     `printLine("fgets() failed.")` (@0x10200c).
  5. Second `if(5==5)` guard, then a 40-byte stack array at `RBP-0x40` zeroed via
     `PXOR/MOVAPS/MOVQ` → `int buffer[10]`.
  6. `CMP [RBP-0x4],0; JS` → if `data < 0`,
     `printLine("ERROR: Array index is negative.")` (@0x102020).
  7. Else `MOV [RBP + RAX*4 - 0x40], 1` → `buffer[data] = 1` with **no upper
     bound check**, then loop `i=0..=9` (`CMP ...,0x9; JLE`) calling
     `printIntLine(buffer[i])`.

## Quantities recovered from assembly
- **Input buffer size = 14 bytes:** `fgets` size argument `ESI = 0xe`.
- **Index/`data` width = 32-bit signed int:** stored/compared as `dword`;
  `CDQE` sign-extends it before use as an index (`RBP + RAX*4`).
- **Negative-only check:** `JS` (jump-if-sign) after `CMP data,0`; there is no
  compare against the upper bound 10 — this is the defect.
- **buffer = `int[10]` (40 bytes):** frame slot `RBP-0x40`, 40 bytes zeroed,
  element stride 4 (`RAX*4`), loop bound `i <= 9`.
- **Formats** (via `read_memory`): printIntLine `"%d\n"` (@0x102074),
  printLine uses `puts`; others recovered similarly (`%hd %f %ld %zu %02x %ls
  %u %g "%d -- %d" %02x`).

## Function mapping (name/address → Rust)
| Binary | Role | Rust |
|---|---|---|
| FUN_001012b4 | main | `fn main` |
| FUN_001011e9 | bad | `fn bad` |
| FUN_00101303 | printLine | `fn print_line` |
| FUN_00101356 | printIntLine | `fn print_int_line` |
| FUN_00101325 | printWLine | `print_w_line` (unused) |
| FUN_0010137d..0010156d | print{Short,Float,Long,LongLong,Size_t,HexChar,Wchar,Unsigned,HexUnsignedChar,Double,Struct,Bytes}Line | matching `print_*` (unused) |
| FUN_001015cf / FUN_001016af | decodeHexChars / decodeHexWChars | `decode_hex_chars` / `decode_hex_wchars` (unused) |
| FUN_0010176a/75/80 | globalReturns{True,False,TrueOrFalse} | `global_returns_*` (unused) |
| FUN_0010179e..00101815 | 18 empty `{}` functions | `empty_fn_00..17` (unused) |

Only `main`, `bad`, `print_line`, `print_int_line` are reachable; the remaining
36 functions are compiled-in but never called in this (OMITGOOD-style) build —
the binary contains no "good" functions and no "Calling good()" strings. They
are ported faithfully and marked `#[allow(dead_code)]` so the translated-function
count matches the 40 successfully disassembled application functions.

## The unsafe operation and its fate in Rust
Original defect: **CWE-129 (improper validation of array index) → CWE-121 (stack
buffer overflow)**. `buffer[data] = 1` where `data = atoi(user_input)` is guarded
only by `data >= 0`; any `data >= 10` writes out of bounds on the stack.

In the Rust port the write is `buffer[data as usize] = 1` on a `[i32; 10]`.
- `data < 0` is handled by the same explicit branch, so negatives never reach the
  index (and `as usize` is never applied to a negative value).
- For `data in 0..=9`: identical observable output.
- For `data >= 10`: safe Rust performs a **bounds check and panics**
  ("index out of bounds: the len is 10 but the index is 20", process aborts with
  a non-zero status) instead of corrupting the stack.

**Defect status: NEUTRALIZED** by safe-Rust slice bounds checking. The out-of-
bounds *write* cannot occur; it becomes a deterministic panic. No `unsafe` was
used anywhere in the crate. This is the "safe Rust semantics neutralize the
unsafe operation naturally" outcome — the logic (missing upper-bound check) was
preserved; only the memory consequence changed.

## libc-faithful helpers
- `fgets_stdin`: reads ≤13 bytes, stops at newline (kept) or EOF, NUL-terminates,
  returns false when EOF with no bytes (NULL case) → drives the "fgets() failed."
  branch.
- `c_atoi`: skip whitespace, optional sign, decimal digits, truncate to i32 —
  matches `(int)strtol`.

## Assumptions / uncertainties
- `srand(time(NULL))` is reproduced but has no effect on output (the PRNG is only
  consumed by the unreachable `globalReturnsTrueOrFalse`); a minimal self-
  contained `rand`/`srand` stand-in is provided rather than glibc's exact PRNG.
- The 18 identical empty functions carry no symbols; their source role is
  unknown, but their bodies are provably empty and unreferenced, so representing
  them as empty Rust fns is behavior-preserving.
- Two long-printing helpers both use `"%ld\n"`; the exact C declared types
  (long vs long long) are not distinguishable from the stripped binary and do not
  affect this program.

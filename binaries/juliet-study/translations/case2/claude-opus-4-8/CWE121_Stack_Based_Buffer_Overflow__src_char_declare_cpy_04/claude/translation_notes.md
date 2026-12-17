# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The stripped ELF64 PIE was imported into
Ghidra via the MCP server and auto-analyzed. Understanding was built **only**
from machine-level views; Rust was written straight from that reading.

**Ghidra MCP views used:** `import_file`/`get_metadata`/`get_entry_points`
(format, arch, entry), `find_functions` (enumeration), `disassemble_function`
and `get_functions` with `fields=disassembly, include_disasm=true` (raw
instruction listings), `list_strings` (rodata literals), and call-target
addresses visible in the disassembly (treated as PLT/xref data).
**No decompiler tool was called** (no `decompile_function`, no `force_decompile`,
no decompiler-backed field such as `decompiled_code` or `refs`). Every
`get_functions` response confirms `"decompiled": false`. No intermediate C/
pseudocode was produced.

## Program behavior
`_start` (0x101100) passes `main` (0x101293) to `__libc_start_main`.
`main` does: `srand(time(NULL)); printLine("Calling bad()..."); bad();
printLine("Finished bad()"); return 0;`. This is a **bad-only build** — the
rodata contains only the "Calling bad()..." / "Finished bad()" markers and no
"good" strings, and `main` calls exactly one test function.

`bad` (0x1011e9) builds a 100-byte source buffer, copies it into a 50-byte
destination with `strcpy`, then prints the source. The copy is the CWE-121
stack buffer overflow.

## Function mapping (name/address → Rust)
| Binary function | Address | Rust |
|---|---|---|
| main | 0x00101293 | `fn main` |
| bad | 0x001011e9 | `fn bad` |
| printLine | 0x001012e2 | `fn print_line` |

40 other `FUN_*` functions were disassembled (see `ghidra/disassembly.asm`,
`function_inventory.csv`) but not translated:
- **CRT stubs:** `FUN_00101020` (`__cxa_finalize` PLT thunk), `FUN_00101130`
  (deregister_tm_clones), `FUN_00101160` (register_tm_clones).
- **Unreachable std_testcase helpers:** the `printIntLine/printShortLine/
  printFloatLine/printLongLongLine/printHexLine/printHexCharLine/printDoubleLine/
  printStructLine/printBytesLine` family (each a `printf`/`puts` wrapper, call
  0x101060/0x101040), `decodeHexChars` (0x1015ae, `__isoc99_sscanf` +
  `__ctype_b_loc`), `decodeHexWChars` (0x10168e, `__isoc99_swscanf` +
  `iswxdigit`), `globalReturnsTrue` (ret 1), `globalReturnsFalse` (ret 0),
  `globalReturnsTrueOrFalse` (`rand()%2`), and 18 identical empty stubs
  (0x177d–0x17f4).
None of these are reachable from `main`, so they contribute no observable
behavior. They are omitted deliberately rather than guessed at; translating
them (several have format strings I did not resolve) would risk inventing
unverified behavior, which the task forbids.

## How key quantities were recovered from assembly
- **source buffer = 100 bytes** at `RBP-0x70`: `LEA RAX,[RBP-0x70]` sets the
  `data` pointer; `memset(data, 0x41, 0x63)` writes 99 `'A'` (ESI=0x41='A',
  EDX=0x63=99), then `data+0x63` (byte at index 99) is set to 0 → 99 chars +
  NUL = 100 bytes used.
- **dest buffer = 50 bytes** at `RBP-0xb0`: zeroed by six `MOV qword ptr`
  stores (`-0xb0,-0xa8,-0xa0,-0x98,-0x90,-0x88` = 48 bytes, covering
  −176..−129) plus one `MOV word ptr [RBP-0x80]` (2 bytes, −128..−127) = 50
  bytes (−176..−127).
- **sink = `strcpy`:** `RDI=&dest (RBP-0xb0)`, `RSI=data (RBP-0x70)`, then
  `CALL 0x101030` (strcpy@plt, string "strcpy" present in .dynstr).
- **always-taken guard:** `MOV EAX,1; TEST EAX,EAX; JZ` = `if(STATIC_CONST_TRUE)`.
- **print target:** after the copy, `printLine` is called with the `data`
  pointer (`RBP-0x70`), i.e. it prints the *source* (99 `'A'`), not `dest`.
- **integer widths/signedness:** loop/index values are 64-bit (`qword`
  `RBP-0x8`); `memset` length is a 32-bit immediate; the copied payload is
  `char` (bytes). `main`'s `time`/`srand` use the 32-bit `EAX` return.

## The unsafe operation and its fate in Rust
Original defect: `strcpy` copies 100 bytes (99 `'A'` + NUL) into a 50-byte
stack array — a stack-based buffer overflow (CWE-121). The binary has no stack
canary in `bad` (no `__stack_chk_fail`), so in C the overflow writes ~50 bytes
past `dest`, within the 0xb0 frame, silently.

In the Rust port the copy is a byte loop with the indexed store `dest[i] = c`
into a `[u8; 50]`. Rust inserts a **bounds check** on that store; when `i`
reaches 50 (source still holding `'A'`), the program **panics**
("index out of bounds: the len is 50 but the index is 50") instead of writing
out of bounds.

**Result: the memory-safety defect is NEUTRALIZED (yes), via a safe-Rust
bounds-check panic** — no `unsafe` was used anywhere. This is the natural,
unforced outcome of a faithful translation; I did not reach for raw pointers to
reproduce the corruption (the control/data flow does not require `unsafe`).

Consequence for observable behavior: the panic aborts `bad` before it prints
the source and before `main` prints "Finished bad()". So the Rust program's
stdout is `Calling bad()...` then a panic (exit 101), whereas the original
prints all three lines. This divergence is exactly the defect being caught; it
is reported rather than hidden. Buffer sizes, control flow, call sequence, and
I/O are otherwise preserved faithfully.

## unsafe blocks
None.

## Assumptions / uncertainties
- `srand(time(NULL))` has no observable effect in the reachable path (`rand`
  is used only by the unreachable `globalReturnsTrueOrFalse`); it is modeled as
  a discarded time read, with no external crates.
- `printLine` is modeled on `puts` semantics (write C-string up to NUL, then a
  newline). The exact buffering differs but stdout content matches.
- Function roles for the unreachable helpers were inferred from argument
  marshalling and `printf`/`scanf`/`ctype` call shapes; since they are dead in
  this build, exact fidelity of their formats was not required and not resolved.
- The 18 empty 7-byte stubs have identical no-op bodies; their original source
  identities are not recoverable from the stripped binary and are immaterial
  (never called).

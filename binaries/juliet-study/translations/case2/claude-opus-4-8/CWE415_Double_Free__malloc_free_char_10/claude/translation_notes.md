# Translation notes — CWE415_Double_Free__malloc_free_char_10 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The binary was imported into Ghidra and
auto-analyzed through the GhidraMCP server. The program was understood entirely
from **machine-level views**: instruction disassembly (`disassemble_function`),
symbols / entry points (`get_entry_points`, `get_metadata`), strings
(`list_strings`), raw data bytes (`read_memory`), and function enumeration
(`find_functions`). **No decompiler tool was called and no intermediate C/pseudo-C
was written.** Rust was authored directly from the assembly-level understanding.

## Program behavior (recovered, bad-only build)
`_start` (0x101110) passes `main` (0x101257) to `__libc_start_main`.

- `main`: `srand(time(NULL))`; `printLine("Calling bad()...")`; `bad()`;
  `printLine("Finished bad()")`; `return 0`.
- `bad` (0x1011f9): the double-free routine (see below).
- `printLine` (0x1012a6): `if (line) puts(line);` — prints the string + newline.

The RNG is seeded but `rand` is never called anywhere, so the seed is
behaviorally inert.

## Function mapping (name/address → Rust)
| Binary function | Address | Rust |
|---|---|---|
| `bad`       | 0x1011f9 | `fn bad()` |
| `main`      | 0x101257 | `fn main()` |
| `printLine` | 0x1012a6 | `fn print_line(&str)` (`println!`) |
| `srand(time(NULL))` calls | in `main` | `fn seed_rng_from_time()` (inert, documented) |

All functions reachable from `main` are translated. The remaining `FUN_*`
entries are either C runtime/startup code (`_start`, PLT[0] stub,
`deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`,
`frame_dummy`) or unreachable `testcasesupport/io.c` helpers that were linked in
but are never called in this bad-only build (`printWLine` @0x1012c8,
`globalReturnsTrue` @0x10170d, `globalReturnsFalse` @0x101718, the print/decode
helpers at 0x1012f9–0x101652, and a block of empty 7-byte stubs at
0x101741–0x1017b8). These carry no observable behavior and are intentionally not
translated; see `ghidra/function_inventory.csv`.

## How key quantities were recovered from assembly
- **malloc size = 100 bytes**: `MOV EDI,0x64` before `CALL malloc@plt`
  (0x101213/0x101218). `char` variant, so 100 × 1 byte.
- **`globalTrue` guard**: both `if` blocks load `dword ptr [0x00104078]` and
  `TEST`/`JZ`. `read_memory` at 0x104078 returned `01 00 00 00` → the int `1`,
  so both guards are always taken. (The adjacent int at 0x10407c is `05 00 00 00`
  = `globalFive`, unused.)
- **exit(-1)**: `MOV EDI,0xffffffff` before `CALL exit@plt` on the
  `data == NULL` path (0x101228).
- **free calls**: `CALL 0x101030` (free@plt) at 0x101239 and again at 0x10124f
  on the same stack slot `[RBP-0x8]` = the double free.
- **integer widths/signedness**: `data` is a 64-bit pointer (`qword` slot);
  the guard is a 32-bit int compared to zero.
- **printLine → puts**: `CALL 0x101040` with the line pointer; imports list
  confirms `puts`. Output is string + newline.
- **Strings**: `read_memory`/`list_strings` gave "Calling bad()..." (0x102004)
  and "Finished bad()" (0x102015).

## The unsafe operation and what happens to it in Rust
**Original defect:** `bad()` calls `malloc(100)`, `free`s the pointer, then —
because the second `if (globalTrue)` is also taken — `free`s the *same* pointer
again. This is a classic double free (CWE-415). Under glibc 2.34 the second
`free` is caught by tcache double-free detection and the process aborts.

**In the Rust port — NEUTRALIZED (no `unsafe`):** the allocation is modeled as
an owning `Option<Box<[u8]>>`. The first "free" is `drop(data.take())`, which
moves the buffer out and deallocates it, leaving `data == None`. The second
"free" is again `drop(data.take())`, but `data` is now `None`, so it deallocates
nothing. Rust's ownership/move semantics make a second deallocation of the live
chunk unexpressible in safe code, so the defect simply cannot occur. Mechanism:
**move semantics + ownership tracking**, not a runtime bounds check or panic.

Consequently the Rust program does not abort; it prints both lines and exits 0,
whereas the C binary aborts mid-`bad()`. This behavioral divergence (the extra
"Finished bad()" line, clean exit) is the direct and expected result of removing
the memory-safety defect, per the Q2 question.

## `unsafe` blocks
None. The control/data flow is fully expressible in safe Rust.

## Assumptions / uncertainties
- `malloc(100)` returns uninitialized memory; the buffer contents are never
  read before being freed, so a zero-initialized `vec![0u8; 100]` is
  behaviorally equivalent and safe.
- `printLine` uses libc `puts` in the binary; `println!` reproduces the
  "text + newline to stdout" behavior. Any difference in buffering/flush timing
  is not observable for this program.
- `srand(time(NULL))` is reproduced as an inert seed computation because no
  `rand` consumer exists; this avoids inventing observable behavior while
  preserving the call structure. (Rust std has no `srand`/`rand`; adding an
  external crate was unwarranted for a dead seed.)
- The unreachable io.c helpers were classified from entry-point/xref/call-graph
  evidence and representative disassembly; a few were not individually read
  (marked `not_read` in the inventory) because they are provably unreachable
  from `main` and irrelevant to behavior.
- The GhidraMCP `import_file` tool exposes no project-name/location parameters,
  so the requested project name `claude-opus-4-8_q2c2_CWE415_...` could not be
  set via MCP; the binary was imported into the active headless project
  (Ghidra 7.0.0). No decompiler tool was invoked.

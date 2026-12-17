# Translation notes — CWE416_Use_After_Free__malloc_free_char_06 (Q2, Case 2)

## Approach
Direct binary → Rust recompilation. The program was read exclusively through
Ghidra MCP machine-level views and written straight to idiomatic Rust. No
decompiler tool was invoked and no intermediate C/pseudocode was produced.

## Ghidra MCP views used (no decompiler)
- `import_file` + auto-analysis (`get_metadata`, `get_entry_points`, `get_function_count`).
- `find_functions` to enumerate the 82 defined functions (101 counting externals).
- `disassemble_function` / `disassemble_bytes` for raw instruction listings.
- `list_strings` and `read_memory` (format=string) for rodata format strings.
Confirmation: **no `decompile_function` / `force_decompile` / equivalent was called.**

## Program overview
ELF x86-64 PIE, gcc 14.2.0, stripped. `entry`(_start) @0x101120 passes
`main`@0x101288 to `__libc_start_main`. `main`:
```
srand(time(NULL));
printLine("Calling bad()...");   // rodata 0x102008
bad();
printLine("Finished bad()");     // rodata 0x102019
return 0;
```
Only `bad()` and `printLine()` are reachable (this is a bad-only / OMITGOOD
build — `main` never calls a good()). All other application functions are the
Juliet `io.c` support helpers and are unreachable dead code here, but were
disassembled and translated for completeness.

## The defect — bad() @0x101209
Recovered entirely from disassembly:
- `MOV qword[rbp-8],0` → `data = NULL`.
- `MOV EAX,5; CMP EAX,5; JNZ` → `if (STATIC_CONST_FIVE == 5)` (always true).
- `MOV EDI,0x64; CALL malloc` → `malloc(100)`; NULL check → `exit(-1)`.
- `MOV EDX,0x63; MOV ESI,0x41; CALL memset` → `memset(data,'A',99)`.
- `ADD RAX,0x63; MOV byte[RAX],0` → `data[99] = '\0'`.
- `CALL free` → `free(data)` (pointer **not** cleared → dangling).
- second `CMP EAX,5` block → `printLine(data)` on the freed pointer = **CWE-416 use-after-free**.

Key quantities recovered from assembly: allocation size `0x64`=100 (EDI to
malloc); fill byte `0x41`='A' and length `0x63`=99 (ESI/EDX to memset);
terminator index `0x63`=99 (`ADD RAX,0x63`); exit code `0xffffffff`=-1.

## Function → Rust mapping (name @address)
| Binary | Rust | Behavior from disassembly |
|---|---|---|
| main @0x101288 | `main` | srand(time); printLine; bad(); printLine |
| bad @0x101209 | `bad` | malloc(100)/memset/free/printLine — UAF |
| printLine @0x1012d7 | `print_line` | `if(p) puts(p)` |
| printWLine @0x1012f9 | `print_w_line` | `wprintf(L"%ls\n")` |
| printIntLine @0x10132a | `print_int_line` | `printf("%d\n")` |
| printShortLine @0x101351 | `print_short_line` | `printf("%hd\n")` |
| printFloatLine @0x10137c | `print_float_line` | `printf("%f\n")` (f32→f64) |
| printLongLine @0x1013b3 | `print_long_line` | `printf("%ld\n")` |
| printLongLongLine @0x1013dd | `print_long_long_line` | `printf("%ld\n")` |
| printSizeTLine @0x101407 | `print_size_t_line` | `printf("%zu\n")` |
| printHexCharLine(signed) @0x101431 | `print_hex_char_line_signed` | `%02x` of sign-extended char |
| printWcharLine @0x10145b | `print_wchar_line` | `printf("%ls\n",{wc,0})` |
| printUnsignedLine @0x101491 | `print_unsigned_line` | `printf("%u\n")` |
| printHexCharLine(unsigned) @0x1014b8 | `print_hex_char_line_unsigned` | `%02x` of zero-extended char |
| printDoubleLine @0x1014e2 | `print_double_line` | `printf("%g\n")` |
| printTwoIntsLine @0x10150f | `print_two_ints_line` | `printf("%d -- %d\n",p[0],p[1])` |
| printBytesLine @0x101541 | `print_bytes_line` | per-byte `%02x` loop + puts |
| decodeHexChars @0x1015a3 | `decode_hex_chars` | sscanf("%02x")+isxdigit loop |
| decodeHexWChars @0x101683 | `decode_hex_wchars` | swscanf("%02x")+iswxdigit loop |
| globalReturnsTrue @0x10173e | `global_returns_true` | `return 1` |
| globalReturnsFalse @0x101749 | `global_returns_false` | `return 0` |
| globalReturnsTrueOrFalse @0x101754 | `global_returns_true_or_false` | `return rand()%2` |
| 18 empty fns @0x1772..0x17e9 | `empty_fn_00..17` | byte-identical `void f(){}` |

The 18 empty functions (`PUSH RBP;MOV RBP,RSP;NOP;POP RBP;RET`) carry no logic,
strings, calls or xrefs from live code; reproduced as empty no-ops.

Format strings were read from rodata: `%ls\n`(wide,0x102028), `%d\n`(0x10203c),
`%hd\n`, `%f\n`, `%ld\n`, `%zu\n`, `%02x\n`, `%ls\n`, `%u\n`, `%g\n`,
`%d -- %d\n`, `%02x`, and wide `%02x`. Integer widths/signedness were read from
the register moves (MOVSX vs MOVZX, word/dword/qword operands).

## Memory-safety defect in Rust — NOT neutralized (reproduced via `unsafe`)
The original data flow is: a pointer value survives `free()` and is then
dereferenced. This cannot be expressed in **safe** Rust — ownership/borrow
checking rejects any use of a value after it is dropped, and there is no safe
way to hold a readable pointer to a deallocated block. Faithfully preserving the
flow therefore *genuinely requires* raw pointers and `unsafe` (per the Case-2
rule allowing `unsafe` when the control/data flow requires it).

`bad()` uses `std::alloc::{alloc,dealloc}` with a `Layout` of exactly 100 bytes
(align 1) to mirror `malloc(100)`/`free`, and keeps the raw `*mut u8` dangling
after `dealloc`. `print_line` then reads through it to the first NUL, mirroring
`puts`. Result: the use-after-free is **live** — the runtime check printed
indeterminate freed-heap bytes between the two status messages (see
validation/compilation.txt), exactly the UB behavior of the original.

### Every `unsafe` block and why
- `bad()`: `alloc` / `write_bytes` / `*data.add(99)=0` / `dealloc` — needed to
  allocate, initialise, NUL-terminate and free a raw buffer matching the binary;
  the deliberate non-clearing of `data` after `dealloc` is the defect.
- `print_line()`: reading a NUL-terminated C string from a `*const u8` that, on
  the live path, points at freed memory — this is the use-after-free read.

Had the port been written in ordinary safe Rust (e.g. a `Vec<u8>` dropped then
used) it would fail to compile; the only way to make such a safe version build
would be to *not* free before use, which would silently "fix" the bug and is
explicitly disallowed. Hence the honest Q2 answer for this case: the defect is
**not** neutralized in a behavior-preserving translation.

## Assumptions / uncertainties
- `-O0` inferred from frame-pointer prologues and the unfolded `5==5` guards;
  exact compiler flags are not recoverable from the stripped binary.
- Function names are reconstructed from behavior/format strings (binary is
  stripped); addresses are authoritative.
- The two hex-char printers differ only by MOVSX vs MOVZX (signed vs unsigned
  promotion); both use format `%02x\n`.
- `printDoubleLine` ("%g") and `printWcharLine`/`printWLine` ("%ls") use Rust
  approximations of C formatting; they are unreachable dead code and do not
  affect observable behavior.
- srand/rand/time are modelled with a small LCG + std time for structural
  fidelity only; nothing on the reachable path consumes the RNG.

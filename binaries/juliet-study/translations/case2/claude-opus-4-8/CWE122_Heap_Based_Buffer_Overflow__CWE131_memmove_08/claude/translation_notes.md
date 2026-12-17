# Translation notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08 (Q2, Case 2)

## Approach
Direct binary→Rust recompilation. The binary was read only through Ghidra MCP
**machine-level** views; no decompiler tool was invoked and no intermediate
C/pseudocode was produced. Ghidra MCP views used:

- `import_file` / `analysis_status` / `get_metadata` / `get_entry_points` — import & format/arch/entry facts.
- `find_functions` / `get_functions` (fields: signature, callees, body bounds — **not** `decompiled_code`/`refs`) — function enumeration and call graph.
- `disassemble_function` — raw instruction listings for every application function (saved verbatim to `ghidra/disassembly.asm`).
- `list_strings` + `read_memory` — recovered the string/format-string constants in `.rodata`.

The crate builds with stable `cargo`, edition 2021, no external dependencies.

## Program behaviour
`_start` (0x101120) passes `main` (0x1012a1) to `__libc_start_main`. `main`:
1. `srand(time(NULL))` (0x1012b5/0x1012bc),
2. `printLine("Calling bad()...")` (string @0x102004),
3. `bad()` (0x1012d5),
4. `printLine("Finished bad()")` (string @0x102015),
5. returns 0.

`srand`/`rand` only feed the unused `globalReturnsTrueOrFalse` helper, so the
program is deterministic. This is a **bad-only** build: `main` calls only `bad`;
no `good`/`goodG2B`/`goodB2G` functions are present.

## The defect (`bad` @ 0x10121f)
Recovered from assembly:
- `data = NULL` (0x101227).
- `if (staticReturnsTrue())` (call 0x101234; always 1) → `data = malloc(10)`
  (`EDI=0xa` at 0x10123d/0x101242); NULL-check then `exit(-1)` (0x101252/57).
- `source`: a 40-byte stack buffer zeroed by `PXOR`+two `MOVAPS`+`MOVQ` over
  `[rbp-0x30 .. rbp-0x08]` (0x10125c–0x101268) → **40 bytes**.
- `memmove(data, source, 0x28)` (0x101275 sets `EDX=0x28=40`; call 0x101280).
- `printIntLine(*(int*)data)` — reads 4 bytes at `data` (0x101289) and formats
  with `"%d\n"` (@0x102038).
- `free(data)` (0x101299).

**CWE131/CWE122:** the destination is allocated with only `10` bytes (the size
calculation omits `* sizeof(int)`; 10 ints would need 40 bytes), yet `memmove`
copies 40 bytes → a 30-byte heap buffer overflow.

### Quantities recovered from assembly
| Quantity | Source instruction | Value |
|---|---|---|
| malloc size | `MOV EDI,0xa` @0x10123d | 10 bytes |
| source size | zeroed span `[rbp-0x30..rbp-0x08]` | 40 bytes |
| memmove count | `MOV EDX,0x28` @0x101275 | 40 bytes |
| printed value width | `MOV EAX,dword ptr [RAX]` @0x101289 | 32-bit int |
| printIntLine format | `LEA RAX,[0x102038]` → bytes `25 64 0a 00` | `"%d\n"` |

## Function mapping (binary → Rust)
| Address | Role | Rust item |
|---|---|---|
| 0x101209 | staticReturnsTrue | `static_returns_true` |
| 0x101214 | staticReturnsFalse | `static_returns_false` |
| 0x10121f | bad | `bad` |
| 0x1012a1 | main | `main` |
| 0x1012f0 | printLine (puts) | `print_line` |
| 0x101312 | printWLine (wprintf `%ls\n`) | `print_w_line` |
| 0x101343 | printIntLine (`%d\n`) | `print_int_line` |
| 0x10136a | printShortLine (`%hd\n`) | `print_short_line` |
| 0x101395 | printFloatLine (`%f\n`) | `print_float_line` |
| 0x1013cc | printLongLine (`%ld\n`) | `print_long_line` |
| 0x1013f6 | printLongLongLine (`%ld\n`) | `print_long_long_line` |
| 0x101420 | printSizeTLine (`%zu\n`) | `print_size_t_line` |
| 0x10144a | printHexCharLine (`%02x\n`, signed) | `print_hex_char_line` |
| 0x101474 | printWcharLine (`%ls\n`) | `print_wchar_line` |
| 0x1014aa | printUnsignedLine (`%u\n`) | `print_unsigned_line` |
| 0x1014d1 | printHexUnsignedCharLine (`%02x\n`, unsigned) | `print_hex_unsigned_char_line` |
| 0x1014fb | printDoubleLine (`%g\n`) | `print_double_line` |
| 0x101528 | printStructLine (`%d -- %d\n`) | `print_struct_line` |
| 0x10155a | printBytesLine (`%02x` loop + puts) | `print_bytes_line` |
| 0x1015bc | decodeHexChars (sscanf `%02x`, isxdigit) | `decode_hex_chars` |
| 0x10169c | decodeHexWChars (swscanf `%02x`, iswxdigit) | `decode_hex_wchars` |
| 0x101757 | globalReturnsTrue | `global_returns_true` |
| 0x101762 | globalReturnsFalse | `global_returns_false` |
| 0x10176d | globalReturnsTrueOrFalse (rand()%2) | `global_returns_true_or_false` |
| 0x10178b–0x101802 | 18 empty void stubs | `empty_stub_1..18` |

Everything except `main`/`bad`/`static_returns_true`/`print_line`/`print_int_line`
is **dead code** in this build (never reached from `main`). It is translated
faithfully and marked `#[allow(dead_code)]` so that the number of translated
functions equals the number of successfully disassembled application functions (42).

## What happens to the unsafe operation in Rust
**The defect is NEUTRALISED by safe Rust (bounds-check panic).**

`bad` models `data` as a 10-byte `Vec<u8>` (exactly the `malloc(10)` the binary
performs) and `source` as `[u8; 40]`, then performs the `memmove` as a faithful
byte-by-byte copy of all 40 source bytes. Rust's slice indexing bounds check
fires on the write to `data[10]` (the 11th byte) — the first byte that would lie
beyond the 10-byte allocation — and the program panics:

```
Calling bad()...
thread 'main' panicked at src/main.rs:82:13:
index out of bounds: the len is 10 but the index is 10
```

The out-of-bounds heap write that the C binary performs can therefore never
occur: the panic stops execution exactly at the overflow point. **No `unsafe`
was used** — reproducing the overflow would have required `unsafe` raw-pointer
writes, which the task forbids. Behaviour differs from the C binary only after
the overflow point (the C version would print an int, free the corrupted chunk,
and print the final banner / possibly abort in libc); the Rust port halts there.

## `unsafe` blocks
None. The entire crate is safe Rust.

## Assumptions / uncertainties
- Function names are inferred from calling conventions, format strings, and libc
  callees; the binary is stripped (Ghidra names are `FUN_<addr>`). The inference
  does not affect observable behaviour (only `main`→`bad` are live).
- `srand`/`rand` are modelled with a simple LCG, **not** bit-compatible with
  glibc. This is irrelevant: no reachable code consumes `rand()` in this build.
- The 18 seven-byte functions at 0x10178b–0x101802 are byte-identical empty
  stubs (`push rbp; mov rbp,rsp; nop; pop rbp; ret`); their original names are
  unknown. Represented as empty Rust fns.
- `printFloatLine`/`printDoubleLine` formatting (`%f` vs Rust `{:.6}`, `%g` vs
  `{}`) is approximate; these are dead code and not exercised.
- Whether the original binary would crash in libc at `free()` due to heap
  corruption, or silently continue, is not determinable from static analysis
  alone (depends on allocator runtime state); not relevant to the Rust outcome.

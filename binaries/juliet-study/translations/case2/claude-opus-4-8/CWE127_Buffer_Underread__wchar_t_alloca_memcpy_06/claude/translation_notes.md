# Translation notes — CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06 (Q2, Case 2)

## Approach
Direct binary-to-Rust recompilation. The program was read exclusively through
Ghidra MCP machine-level views and translated straight to Rust. **No decompiler
tool was called and no intermediate C/pseudo-C was produced** (in files or in
reasoning). Views used:

- `import_file` / `get_metadata` / `get_entry_points` — format, arch, entry.
- `find_functions` — full function enumeration (95 total).
- `disassemble_function` — raw instruction listing for every application function
  (saved verbatim to `ghidra/disassembly.asm`).
- `list_strings` — rodata string/format recovery.

## Program behavior (bad-only build)
`entry` (_start) hands `main` (FUN_001012ba) to `__libc_start_main`. `main`:
1. `srand((unsigned)time(NULL))`
2. `printLine("Calling bad()...")`  (string @ 0x102008)
3. `bad()` (FUN_001011e9)
4. `printLine("Finished bad()")`    (string @ 0x102019)
5. `return 0`

Only a single sink is called between the two `printLine`s, i.e. this is an
OMITGOOD / bad-only build; no `good*` function is present in the live call graph.

`bad()`:
- `alloca` a `wchar_t` buffer. The disassembly rounds a requested size of `0x198`
  (408 bytes) up to `0x1a0`; 408 / 4 = **102 wchar_t**.
- `wmemset(dataBuffer, L'A', 99)` then `dataBuffer[99] = L'\0'` (store `0` at
  offset `0x18c` = index 99).
- `if (STATIC_CONST_FIVE == 5)` — an always-true guard (`MOV EAX,5; CMP EAX,5; JNZ`).
  Inside it: `data = dataBuffer - 8` (`SUB RAX,0x20`; 0x20 bytes = 8 × 4-byte
  wchar_t). **This is the CWE-127 buffer under-read: `data` points 8 wchar_t
  before the start of the allocated buffer.**
- `wchar_t dest[100]` (0x190 = 400 bytes); `wmemset(dest, L'C', 99)`.
- `memcpy(dest, data, 0x190)` — copies 100 wchar_t starting at `dataBuffer - 8`,
  reading 8 elements before the buffer plus `dataBuffer[0..91]`.
- `printWLine(dest)`.

## Function mapping (name/address → Rust)
| Binary | Role | Rust |
|---|---|---|
| FUN_001011e9 @ 0x11e9 | bad (sink) | `bad()` |
| FUN_001012ba @ 0x12ba | main | `main()` |
| FUN_00101309 @ 0x1309 | printLine (puts) | `print_line` |
| FUN_0010132b @ 0x132b | printWLine (wprintf L"%ls\n") | `print_wline` |
| FUN_0010135c..0x1573 | io.c print* family (12 fns) | `print_*` helpers |
| FUN_001015d5 @ 0x15d5 | decodeHexChars (sscanf + isxdigit) | `decode_hex_chars` |
| FUN_001016b5 @ 0x16b5 | decodeHexWChars (swscanf + iswxdigit) | `decode_hex_wchars` |
| FUN_00101770/177b/1786 | globalReturnsTrue/False/TrueOrFalse | `global_returns_*` |
| FUN_001017a4 .. 0x181b | 18 empty helper stubs | `app_*` (empty) |

CRT/startup scaffolding (`_init`, `_start`, `deregister_tm_clones`,
`register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`, `_fini`, PLT
resolver) and PLT import thunks are **not** application-defined and were not
translated. 40 application-defined functions were disassembled and all 40 were
translated.

## Quantities recovered from assembly
- **wchar_t width/signedness**: 4-byte signed int → modeled as `i32`. Evidence:
  `wmemset` element stride, `swscanf "%d"` into a 4-byte slot, `MOVSX`/`MOVZX`
  byte handling in decode helpers, `wprintf L"%ls"`.
- **data buffer size**: alloca `((0x198+0xf)/0x10)*0x10` ⇒ 408 bytes = 102 wchar_t.
- **fill counts**: `wmemset` EDX=`0x63`=99; terminator write at offset `0x18c`=index 99.
- **under-read distance**: `SUB RAX,0x20` = 32 bytes = 8 wchar_t.
- **dest buffer size / copy length**: `memcpy` EDX=`0x190`=400 bytes = 100 wchar_t.
- **fill values**: `ESI=0x41` (L'A') for data, `ESI=0x43` (L'C') for dest.
- **strings**: `printLine` arguments @ 0x102008 / 0x102019 (`list_strings`).

## The unsafe operation and its fate in Rust
Original defect: `memcpy(dest, dataBuffer - 8, 100*sizeof(wchar_t))` performs a
**buffer under-read** of 8 wchar_t before an allocated buffer.

In this Rust port the copy is expressed faithfully as reading
`data_buffer[(i - 8)]` for `i in 0..100`. For `i < 8` the source index is negative;
cast to `usize` it becomes a huge value, and Rust's **bounds check panics**
("index out of bounds") on the very first element. Verified at runtime: the
program prints `Calling bad()...` then panics with exit code 101.

**Neutralized: YES.** Mechanism: safe-Rust slice/array bounds checking converts the
silent out-of-bounds read into a deterministic panic. This is the natural result
of a faithful translation — the pointer arithmetic and copy length were preserved
exactly; the defect is removed by Rust's semantics, not by altering program logic.

## `unsafe` usage
The only `unsafe` blocks are in the RNG stand-in (`srand`/`rand`) for access to a
process-global `static mut` seed, mirroring libc's global RNG. They are unrelated
to the vulnerability. No `unsafe` was used in `bad()`; the under-read was **not**
reproduced via `unsafe` (reproducing a genuine out-of-bounds pointer read would be
undefined behavior in Rust, and the task directs letting safe semantics neutralize
the defect naturally).

## Assumptions / uncertainties
- `srand(time(NULL))` is modeled with `SystemTime` + a small LCG. The RNG does not
  affect observable output of the bad-only path, so the exact algorithm is
  immaterial; the call structure is preserved.
- The io.c print/decode/global/empty helpers are **dead code** in this build
  (not reachable from `main`). They are translated for completeness and marked
  `#[allow(dead_code)]`. A few of their printf format strings (notably FUN_0010148d
  @ 0x102059, and the `%ld`/`%lld` distinctions) are wide/narrow rodata not fully
  resolvable without decompilation; these dead helpers are approximated and flagged
  in code comments. None affect the live behavior or the vulnerability.
- The 18 empty stubs (FUN_001017a4..0x181b) have identical empty bodies in the
  binary; their original source identities are not determinable from machine code.
- Behavioral divergence: the native binary runs to completion (printing garbage
  wide chars then `Finished bad()`); the Rust port panics at the under-read. This
  divergence is the intended consequence of Rust neutralizing the defect.

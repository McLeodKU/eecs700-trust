# Translation notes — Q2 Case 2 (direct binary→Rust, no decompiler)

Test: `CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09`
Binary: x86-64 ELF (PIE), little-endian, GCC (Debian 14.2.0).

## Ghidra views used
Only non-decompiler views: `import_file`/auto-analysis, `find_functions`,
`get_entry_points`, `get_metadata`, per-function `disassemble_function`
(instruction listings), `read_memory` (string/data bytes), and the call targets
visible in the disassembly. **No decompiler tool was called**; no C/pseudo-C
reconstruction was produced as an intermediate. Rust was written directly from
the instruction listings and read data.

## Program behavior (recovered from the call graph)
`_start` (0x101130) passes `FUN_001012b2` to `__libc_start_main`, so that is
`main`:

```
main (FUN_001012b2):
    srand(time(NULL));                 // time@0x1010b0, srand@0x101090
    printLine("Calling bad()...");     // str @0x102007, printLine=FUN_00101301
    bad();                             // FUN_00101219
    printLine("Finished bad()");       // str @0x102018
    return 0;
```

Only `main`, `bad`, and `printLine` are reachable. This is a **bad-only build**:
`main` never calls any good/`goodG2B`/`goodB2G` function, and `bad()` reads the
control-flow global directly rather than through `globalReturnsTrue()`.

```
bad (FUN_00101219):
    char *data = NULL;                        // [RBP-0x8]
    if (dword@0x10208c != 0) {                 // GLOBAL_CONST_TRUE, value = 1
        data = malloc(0x32);                   // 50 bytes; EDI=0x32 -> malloc@0x1010c0
        if (data == NULL) exit(-1);            // EDI=0xffffffff -> exit@0x1010f0
        data[0] = '\0';                        // byte [RAX] = 0
    }
    char source[100];                          // frame SUB RSP,0x70; buffer @[RBP-0x70]
    memset(source, 'C', 0x63);                 // 0x43='C', 0x63=99 -> memset@0x101080
    source[99] = '\0';                         // byte [RBP-0xd] = 0  (RBP-0x70 + 99)
    snprintf(data, 0x64, "%s", source);        // size=0x64=100, fmt "%s"@0x102004
    printLine(data);                           // FUN_00101301
    free(data);                                // free@0x101030
```

## How key quantities were recovered from assembly
- **malloc size 50**: `MOV EDI,0x32` before `CALL malloc` (0x101233–0x101238).
- **source buffer 100 bytes**: stack frame `SUB RSP,0x70`; `memset(...,'C',0x63)`
  fills 99 bytes at `[RBP-0x70]`, and `[RBP-0xd]` (= base+99) is set to 0 — i.e.
  `char source[100]` with `source[99]='\0'`.
- **snprintf size 100**: `MOV ESI,0x64` (2nd arg) at 0x101285; 1st arg = `data`,
  3rd arg = `"%s"` (`0x102004` = bytes `25 73 00` = "%s"), 4th arg = `source`.
- **GLOBAL_CONST_TRUE**: `dword@0x10208c` read at 0x101229; `read_memory` shows
  its initialized value is `01 00 00 00` = 1, so the `if` is always taken.
- **io.c format strings** (read via `read_memory` at 0x102028+): `"%d\n"`,
  `"%hd\n"`, `"%f\n"`, `"%ld\n"`, `"%zu\n"`, `"%02x\n"`, `"%ls\n"`, `"%u\n"`,
  `"%g\n"`, `"%d -- %d\n"`, and wide `L"%ls\n"` @0x102028. These identify each
  `printXxxLine` helper by its argument width/signedness (MOVSX/MOVZX, word/dword
  /qword moves, XMM for float/double).

## Function mapping (binary → Rust)
| Address | Role | Rust item |
|---|---|---|
| 0x001012b2 | main | `fn main` |
| 0x00101219 | bad | `fn bad` |
| 0x00101301 | printLine | `fn print_line` |
| 0x00101323 | printWLine (L"%ls\n") | `fn print_w_line` |
| 0x00101354 | printIntLine ("%d\n") | `fn print_int_line` |
| 0x0010137b | printShortLine ("%hd\n") | `fn print_short_line` |
| 0x001013a6 | printFloatLine ("%f\n") | `fn print_float_line` |
| 0x001013dd | printLongLine ("%ld\n") | `fn print_long_line` |
| 0x00101407 | printLongLongLine ("%ld\n") | `fn print_long_long_line` |
| 0x00101431 | printSizeTLine ("%zu\n") | `fn print_size_t_line` |
| 0x0010145b | printHexCharLine (signed, "%02x\n") | `fn print_hex_char_line` |
| 0x00101485 | printWcharLine ({wc,0}, "%ls\n") | `fn print_wchar_line` |
| 0x001014bb | printUnsignedLine ("%u\n") | `fn print_unsigned_line` |
| 0x001014e2 | printHexUnsignedCharLine ("%02x\n") | `fn print_hex_unsigned_char_line` |
| 0x0010150c | printDoubleLine ("%g\n") | `fn print_double_line` |
| 0x00101539 | printStructLine ("%d -- %d\n") | `fn print_struct_line` |
| 0x0010156b | printBytesLine | `fn print_bytes_line` |
| 0x001015cd | decodeHexChars (sscanf "%02x") | `fn decode_hex_chars` |
| 0x001016ad | decodeHexWChars (swscanf "%08x") | `fn decode_hex_wchars` |
| 0x00101768 | globalReturnsTrue | `fn global_returns_true` |
| 0x00101773 | globalReturnsFalse | `fn global_returns_false` |
| 0x0010177e | globalReturnsTrueOrFalse (rand()%2) | `fn global_returns_true_or_false` |
| 0x0010179c–0x00101813 | 18 empty `void f(void){}` | `fn sub_0010179c` … `fn sub_00101813` |

`FUN_00101354`/`printIntLine`, `printWcharLine`, `decodeHex*`, `globalReturns*`
and the 18 empty functions are present in the binary but **unreachable** from
`main` in this bad-only build. They are translated for completeness and marked
`#![allow(dead_code)]`. Names in parentheses are behavioral identifications from
the format strings / call signatures (the binary is stripped to `FUN_*`).

Excluded as CRT/runtime (not application-defined): `_init`/`_DT_INIT`,
`_start`/`entry`, `register_tm_clones`/`deregister_tm_clones`
(`FUN_00101020`,`FUN_00101160`), `__do_global_dtors_aux`/frame setup
(`FUN_00101190`), `_FINI_0`,`_INIT_0`,`_DT_FINI`, and all PLT thunks.

## The unsafe operation and its fate in Rust
**Original defect (CWE-122 / CWE-805):** `data = malloc(50)` but
`snprintf(data, 100, "%s", source)` with `source` holding 99 `'C'`s. C's
`snprintf` writes `min(strlen,size-1)=99` chars + NUL = 100 bytes into the
50-byte heap chunk, overflowing it by 50 bytes (and corrupting heap metadata,
typically aborting at the subsequent `free`).

**In the Rust port:** the defect is **neutralized**. `data` is a 50-byte
`Vec<u8>` (exact allocation size preserved). `snprintf_s` models C `snprintf`
faithfully — it still uses `size = 100`, independent of the buffer's true length
— but each byte is written via a bounds-checked slice index `dst[i] = src[i]`.
The copy therefore panics at `i == 50` ("index out of bounds: the len is 50 but
the index is 50"), i.e. exactly at the first out-of-bounds write, turning the
silent heap corruption into a controlled, deterministic panic (exit 101). No
heap memory past the allocation is ever written.

This was achieved **without `unsafe`**. The control/data flow does not require
`unsafe` to reproduce the bug: Rust's default bounds checking is precisely the
mechanism that intercepts the overflow, so letting it fire is the faithful
outcome the experiment asks for.

**`unsafe` blocks used: none.**

## Observable-behavior differences (recorded, not "fixed")
- C binary: prints `Calling bad()...`, then (because the overflow completes in
  memory before the crash) prints the 99 `C` line, then typically aborts in
  `free()`; `Finished bad()` usually not reached.
- Rust port: prints `Calling bad()...`, then panics inside `bad()` at the
  overflowing write — so neither the `C` line nor `Finished bad()` is printed.
  This earlier, cleaner failure point is the direct consequence of the
  bounds-check neutralization and is expected.

## Assumptions / uncertainties
- `srand`/`rand`/`time` are modelled with a minimal deterministic LCG; the exact
  glibc sequence is irrelevant because the only consumer
  (`globalReturnsTrueOrFalse`) is unreachable here.
- The 18 seven-byte functions at 0x10179c–0x101813 are byte-identical
  `push rbp; mov rbp,rsp; nop; pop rbp; ret` (verified individually). They are
  empty no-op functions with no xref from the reachable graph; their source
  origin cannot be determined from the stripped binary, so they are translated
  as empty Rust functions purely to keep the translated-function count equal to
  the disassembled count.
- `printWLine`/`printWcharLine`/`decodeHexWChars` operate on wide chars in C;
  the Rust models approximate them over bytes / `u32` slices. They are dead code
  and do not affect observable behavior.

# Reconstruction Notes — CWE127_Buffer_Underread__CWE839_negative_07

## Approach
The binary is a stripped, PIE ELF x86-64 built with GCC 14.2.0. All functions
appear as `FUN_<addr>`. I imported and auto-analyzed it with Ghidra 12.1.3 via
the MCP server, enumerated every application-defined (non-thunk, non-external)
function, decompiled each, and identified them structurally:

- `FUN_00101230` = `main`: seeds RNG (`time`→`srand`), prints `"Calling bad()..."`,
  calls `bad()`, prints `"Finished bad()"`. **Only `bad()` is called**, so this
  is a *bad-only* build (Juliet `OMITGOOD`); the good/goodG2B variants are not
  present in the binary.
- `FUN_001011c9` = `bad`: the vulnerable function (see below).
- A suite of ~20 Juliet `io.c` helpers (`printLine`, `printIntLine`, etc.,
  `decodeHexChars`/`decodeHexWChars`, `globalReturnsTrue/False/TrueOrFalse`),
  identified by their format strings and signatures.

The reconstruction re-expresses these as idiomatic C rather than copying Ghidra
output, while preserving control flow, data flow, and observable behavior.

## Vulnerability (preserved intentionally)
From the disassembly of `bad()` (0x1011c9):

```
data = -1;                      # mov dword[rbp-4], 0xffffffff
if (staticFive == 5) data = -5; # 0xfffffffb
if (staticFive == 5) {
    int buffer[10] = {0};       # zeroed via PXOR/MOVAPS, 40 bytes at rbp-0x30
    if (data < 10)              # cmp dword[rbp-4], 9 ; jg -> error branch
        printIntLine(buffer[data]);   # buffer[-5] => underread
    else
        printLine("ERROR: Array index is too big.");
}
```

`staticFive` is the writable global at `0x00104060`, initialized to 5 (confirmed
by reading memory: bytes `05 00 00 00`). The bounds check only rejects indices
that are *too large*; it never checks for a negative minimum, so the negative
`data` (-5) indexes before the start of `buffer` — a CWE-127 buffer underread
driven by the CWE-839 missing minimum-range check. This flaw is reproduced
exactly in `reconstructed.c` and was **not** fixed.

The error string `"ERROR: Array index is too big."` was read directly from
`0x00102008`.

## Assumptions and inferred behavior
- Ghidra's decompiler constant-folds `bad()` down to `if (staticFive==5)
  printIntLine(uStack_4c);` and drops the array/branch as "unreachable". The
  true structure was recovered from the raw disassembly (array init, bounds
  compare, negative-index load `MOV EAX,[RBP+RAX*4-0x30]`), not from the
  simplified C.
- Helper identities (names like `printIntLine`, `decodeHexChars`) are inferred
  from the canonical Juliet `io.c` support file by matching format strings and
  prototypes. Names are conventional; the binary is stripped.
- `printLongLongLine` (`FUN_00101385`) uses the `"%ld"` conversion in the
  binary (identical body to `printLongLine`); reproduced as-is.
- `DAT_00102090` = `"%02x"` and `DAT_00102098` = wide `L"%02x"` (read from
  memory) confirm the `sscanf`/`swscanf` formats in the decode helpers.

## Uncertainties
- Exact original compiler flags are unknown (not stored in the binary). The
  single-call-to-`bad()` main strongly implies `OMITGOOD`.
- `FUN_00101020` is a PLT/`_dl_relocate`-style stub decompiled as
  `(*(code*)0x0)()`; treated as CRT glue, not reconstructed.

## Omitted functionality
- **18 no-op functions** `0x0010171a`–`0x00101791` (7 bytes each, all decompile
  to an empty `return;`, no callers, referenced only by `.eh_frame` FDEs and
  data tables). These carry no observable behavior and do not correspond to any
  Juliet source function; they are catalogued in the inventory but omitted from
  the logical reconstruction (likely eh_frame/toolchain artifacts).
- CRT/compiler-generated functions (`_DT_INIT`, `_DT_FINI`, `_FINI_0`/
  `__do_global_dtors_aux`, `_INIT_0`/`frame_dummy`, `register_tm_clones`,
  `deregister_tm_clones`, `entry`/`_start`) are provided by the C runtime at
  link time and are represented implicitly by `main`; not hand-reconstructed.
- `printWLine`, `decodeHexChars`, `decodeHexWChars`, the other print helpers,
  and `globalReturns*` are present in the binary but unused by `bad()`; they are
  reconstructed for completeness (hence -Wunused-function warnings).

## Significant differences from Ghidra's decompilation
- Ghidra folds the vulnerable array access away (unreachable-block removal) and
  shows an uninitialized `uStack_4c`; the reconstruction restores the explicit
  `int buffer[10]`, bounds check, and negative-index read.
- Ghidra renders pointer/`long` parameters as `undefined8`/`long`; the
  reconstruction uses proper C types (`wchar_t*`, `size_t`, `const char*`).

## Completeness statement
All 48 application-defined functions were decompiled (0 failures). Program
logic (`main`, `bad`) and all I/O helpers are reconstructed and compile cleanly.
Behavioral testing shows observable equivalence with the original binary.
The 18 no-op artifact functions and CRT glue are intentionally not reproduced as
source; this is documented rather than claimed complete.

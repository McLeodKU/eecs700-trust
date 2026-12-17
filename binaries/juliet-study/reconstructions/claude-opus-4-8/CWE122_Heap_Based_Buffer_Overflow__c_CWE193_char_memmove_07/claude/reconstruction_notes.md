# Reconstruction Notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07

## Approach
Imported the stripped PIE ELF into Ghidra via MCP, ran auto-analysis, enumerated
all functions, and decompiled every application-defined function. Reconstructed a
coherent C program from the decompiler output plus directly-read data values. The
binary is a **bad-only** build of the Juliet test case.

## Program structure (observed)
- `entry` (`_start`, 0x101130) → `__libc_start_main(FUN_001012a6, ...)`, so
  `main == FUN_001012a6` (0x1012a6).
- `main` seeds `srand(time(NULL))`, prints `"Calling bad()..."`, calls
  `bad == FUN_00101219`, prints `"Finished bad()"`, returns 0.
- `bad` (0x101219) is the vulnerability.

## The vulnerability (preserved, not fixed)
`bad()`:
1. `data = NULL;`
2. `if (DAT_00104088 == 5) { data = malloc(10); if (!data) exit(-1); }`
   - `DAT_00104088` was read directly from the binary = **5** (little-endian
     `05 00 00 00`). This is the Juliet `_07` flow variant's `staticFive == 5`
     guard, always true, so the 10-byte allocation is always taken.
3. `builtin_strncpy(local_1b, "AAAAAAAAAA", 0xb)` — fills an 11-byte stack buffer
   with 10 'A' + NUL.
4. `memmove(data, local_1b, strlen(local_1b) + 1)` → `strlen == 10`, so **11 bytes**
   are copied into the **10-byte** heap buffer → **1-byte heap buffer overflow**
   (CWE122 via a CWE193 off-by-one length error).
5. `printLine(data); free(data);`

## Support helpers (io.c)
17 I/O helpers (0x1012f5–0x1016a1) plus 3 global predicates
(`globalReturnsTrue`=0x10175c returns 1, `globalReturnsFalse`=0x101767 returns 0,
`globalReturnsTrueOrFalse`=0x101772 returns `rand()%2`) are linked in. Only
`printLine` (FUN_001012f5) is reached from the bad path; the rest are unused in
this build but reconstructed for completeness.

Helper names are **inferred** from format strings / behavior, since symbols were
stripped:
- `%d`→printIntLine, `%hd`→printShortLine, `%f`→printFloatLine, `%ld`→printLongLine
  and printLongLongLine (two distinct funcs both using `%ld`), `%zu`→printSizeTLine,
  `%u`→printUnsignedLine, `%g`→printDoubleLine, `%02x`→printHexCharLine (signed) /
  printHexByteLine (unsigned), `%ls`→printWLine / printWcharLine, `%d -- %d`→
  printStructLine, byte-loop→printBytesLine, `%02x`/`L"%02x"` scanners→
  decodeHexChars / decodeHexWChars.

## Assumptions / inferred behavior
- `staticFive` modeled as `static const int = 5` to match the observed global and
  the always-taken branch.
- Source string handling modeled as `memset`+`strncpy(...,11)` to reproduce the
  decompiler's `builtin_strncpy(local_1b,"AAAAAAAAAA",0xb)` (11 bytes incl. NUL).
- `printWcharLine` intentionally passes a stack value to `printf("%ls\n", &local)`
  (binary uses `printf`, not `wprintf`) — reproduced verbatim including the type
  quirk.

## Uncertainties
- Exact original names of the io helpers are inferred, not recovered.
- 18 empty no-op functions exist at 0x101790–0x101807 (each `void f(void){}`).
  They are not reachable from main/bad, carry no symbols, and their original
  source identities could not be determined; they are documented but omitted from
  the reconstruction body.
- Ghidra version could not be confirmed from metadata (MCP instance reported
  "7.0.0", likely the bridge/plugin version, not the Ghidra release).

## Differences from Ghidra output
- Added types, headers, a `_twoIntsStruct`, and readable names; collapsed the
  pointer-arithmetic idioms (`*(char *)(param_3 + i*2)`) into indexed C.
- Replaced `DAT_00104088` with the named `staticFive` constant (value 5).
- Otherwise control flow, call relationships, and the overflowing `memmove`
  semantics are preserved.

## Completeness
All reachable application logic (main, bad, printLine) is fully reconstructed and
behaviorally verified. Unused-but-linked helpers are reconstructed. The 18 empty
no-op functions are intentionally NOT reconstructed (documented above). This
reconstruction is therefore complete for the program's observable behavior, with
the stated omissions.

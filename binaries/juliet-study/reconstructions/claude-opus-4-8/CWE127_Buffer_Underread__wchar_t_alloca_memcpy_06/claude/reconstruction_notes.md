# Reconstruction Notes — CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06

## Approach
Imported the stripped x86-64 PIE ELF into Ghidra (7.0.0), ran auto-analysis,
enumerated functions, and decompiled every application-defined function. The
program is a Juliet-style CWE-127 (Buffer Under-read) test case compiled as a
**bad-only** build: the driver (reconstructed as `main`) calls only the
vulnerable function and the standard `std_testcase` I/O helpers (`io.c`). The
reconstruction re-expresses the observed behavior as idiomatic C, preserving
control/data flow and the intentional flaw.

## The vulnerability (preserved, not fixed)
`bad()` = `FUN_001011e9`:
1. `data = alloca(100 * sizeof(wchar_t))` — source buffer (binary computes an
   aligned alloca of 0x198→rounded bytes; disassembly `SUB RSP,RAX`).
2. `wmemset(data, L'A', 99); data[99] = L'\0';`
3. Always-true compile-time guard (`MOV EAX,5; CMP EAX,5; JNZ`), i.e.
   `if (5 == 5)`, then **`data -= 8`** (binary `SUB RAX,0x20` = 8 * 4 bytes).
4. `wmemset(dest, L'C', 99)` into a second 100-element buffer.
5. `memcpy(dest, data, 100 * sizeof(wchar_t))` — copies 400 bytes starting
   8 `wchar_t` BEFORE the allocation ⇒ out-of-bounds **read** (under-read).
6. `printWLine(dest)`.

GCC independently flags this during compilation of the reconstruction
(`-Wstringop-overread`, "offset -32 into source object"), confirming fidelity.

## Function mapping
40 application-defined functions. `FUN_001011e9`→`bad`, `FUN_001012ba`→`main`,
and 17 `io.c` helpers (`printLine`, `printWLine`, `printIntLine`,
`printShortLine`, `printFloatLine`, `printLongLine`, `printLongLongLine`,
`printSizeTLine`, `printHexCharLine`, `printWcharLine`, `printUnsignedLine`,
`printHexByteLine`, `printDoubleLine`, `printStructLine`, `printBytesHexLine`,
`decodeHexChars`, `decodeHexWChars`), plus `globalReturnsTrue/False/TrueOrFalse`,
plus 18 empty-bodied functions. See `ghidra/function_inventory.csv`.

## Assumptions and inferred behavior
- Names are INFERRED from behavior/format strings (binary is stripped); only
  the flaw site and the main/bad driver relationship are certain.
- `printLongLongLine` (`FUN_0010140f`) uses the `%ld` conversion in the binary
  (byte-identical to the `long` printer) — reproduced verbatim, not "corrected"
  to `%lld`.
- The two decode helpers' format constants were read from the binary:
  `DAT_00102070 = "%02x"` (narrow) and `DAT_00102078 = L"%02x"` (wide).
- `main` seeds `srand(time(NULL))` even though the only consumer
  (`globalReturnsTrueOrFalse`) is unreachable in this bad-only build.

## Uncertainties
- The 18 empty functions (`FUN_001017a4`..`FUN_0010181b`, each
  `push rbp;mov rbp,rsp;nop;pop rbp;ret`) have unrecoverable names; they are
  most plausibly unused good/sink stubs retained by the build. Represented as
  `empty0..empty17`.
- Exact storage of the source buffer: the binary uses `alloca`; two sibling
  fixed arrays also appear in the Ghidra frame. The reconstruction uses
  `alloca` for the source (matching the flaw mechanics) and a fixed array for
  the destination.

## Omitted functionality
- CRT/compiler scaffolding is decompiled and listed in the inventory but NOT
  reconstructed: `_start`(entry), `frame_dummy`, `__do_global_dtors_aux`,
  `register`/`deregister_tm_clones`, `_DT_INIT`, `_DT_FINI`, PLT-0 stub
  (`FUN_00101020`). These are standard and not part of the test source.
- No `good()` path exists in this binary (bad-only build); none was invented.

## Differences from Ghidra output
- Ghidra renders the alloca'd source as a fixed `wchar_t awStack_340[102]` and
  the pointer adjustment as `local_18 + -8`; the reconstruction uses an explicit
  `alloca` and `data -= 8` to make the under-read mechanism clear.
- Pretty names and standard `<ctype.h>`/`<wctype.h>` calls replace Ghidra's
  `__ctype_b_loc()[...] & 0x1000` idiom and `&DAT_...` format references.
- Observable behavior is unchanged.

## Completeness
All 40 application-defined functions were decompiled and reconstructed. No
application function or behavior is known to be missing. Functional equivalence
of the under-read *payload* is not claimed (it reads uncontrolled memory); only
observable control flow and output were validated — see
`validation/behavioral_tests.txt`.

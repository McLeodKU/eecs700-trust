# Reconstruction Notes — CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04

## Approach
Stripped ELF64 x86-64 PIE, gcc-built. Imported into Ghidra 7.0.0 (headless) and
auto-analyzed. Identified 40 application-defined functions (the test-case code plus
the Juliet `io.c` support library) and separated them from CRT/linker glue
(`entry`/`_start`, `_DT_INIT`, `_DT_FINI`, `_FINI_0`, `_INIT_0`,
register/deregister_tm_clones, the `FUN_00101020` PLT stub) and PLT thunks.
All 40 were decompiled and reconstructed into coherent C.

This is a **bad-only build**: `main` calls only `bad()` (no `good()` /
goodG2B / goodB2G paths, no `OMITGOOD` branches present).

## Program behavior (bad path)
`bad()` declares `char dataBuffer[100]`, sets `data = dataBuffer`, fills 99 bytes
with `'A'` and NUL-terminates at index 99. It then declares `char dest[50] = ""`
and does `strcpy(dest, data)` — copying 100 bytes into a 50-byte stack buffer:
the CWE-121 stack-based buffer overflow. The flaw is preserved intentionally.
`printLine(data)` then prints the 99 'A' source string.

## Name inference
Function identities were inferred from body shape against the known Juliet
`io.c` API (see mapping header in `reconstructed.c`): `printLine`, `printWLine`,
`printIntLine`, `printShortLine`, `printFloatLine`, `printLongLine`,
`printLongLongLine`, `printSizeTLine`, `printHexCharLine`, `printWcharLine`,
`printUnsignedLine`, `printHexUnsignedCharLine`, `printDoubleLine`,
`printStructLine`, `printBytesLine`, `decodeHexChars`, `decodeHexWChars`,
`globalReturnsTrue`, `globalReturnsFalse`, `globalReturnsTrueOrFalse`.

## Assumptions / inferred behavior
- `printLongLongLine` (FUN_001013e8) uses `"%ld"` with a 64-bit argument in the
  binary; on LP64 this matches both `long` and `long long`. Reconstructed as a
  distinct function to mirror the separate address.
- `decodeHexChars`/`decodeHexWChars` use `_ISxdigit` bit 0x1000 via
  `__ctype_b_loc()` / `iswxdigit`; reconstructed with `isxdigit`/`iswxdigit`.
  Format strings confirmed from memory: `DAT_00102074` = `"%02x"`,
  `DAT_0010207c` = `L"%02x"`.
- `globalReturnsTrue/False/TrueOrFalse` match the standard Juliet globals;
  they are unused on the bad-only path but present in the binary.

## Uncertainties / omitted functionality
- **18 empty `void()` stubs** (`FUN_0010177d` … `FUN_001017f4`, 7 bytes each,
  body `return;`). Their original identities are not recoverable from the
  stripped binary — likely additional `io.c` helpers or higher-order pointer
  sinks whose bodies are empty/optimized. Reproduced as empty `stub_*` functions
  for completeness; they are never called on the bad path.
- CRT/glue functions were intentionally excluded from the reconstruction
  (not application-defined).

## Differences from Ghidra output
- Ghidra emitted the 50-byte zeroing of `dest` as 50 individual byte stores
  (`local_b8[0..0x31] = '\0'`); reconstructed as `char dest[50] = ""`, which is
  the semantically equivalent source form.
- Named functions/parameters meaningfully instead of `FUN_*`/`param_*`;
  used `size_t`/typed signatures in place of Ghidra's `undefined`/`long`.
- Behavior, control flow, and the overflow are preserved.

## Completeness
All 40 application-defined functions are represented. No application behavior is
known to be missing; the only irreducible uncertainty is the original purpose of
the 18 empty stubs.

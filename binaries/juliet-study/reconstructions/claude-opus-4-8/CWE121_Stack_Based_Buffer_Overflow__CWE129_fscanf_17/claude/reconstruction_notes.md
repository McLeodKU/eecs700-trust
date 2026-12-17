# Reconstruction Notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17

## Approach
Stripped ELF64 x86-64 PIE binary imported into Ghidra (MCP server v7.0.0) and
auto-analyzed. All 40 application-defined functions were decompiled natively and
saved verbatim to `ghidra/decompiled.c`. From that output plus the referenced
rodata strings, an independent, coherent C program was written in
`claude/reconstructed.c`, mapping each `FUN_*` to its Juliet-style role.

This is a **"bad-only" build**: only the vulnerable path (`bad`), its driver
(`main`), the shared io.c print helpers, the hex-decode helpers, the three
`globalReturns*` helpers, and 18 empty-bodied stub functions are present. No
`good`/`goodG2B`/`goodB2G` functions exist in the binary.

## Vulnerability (preserved, not fixed)
`bad()` reads a signed int index from stdin via `fscanf(stdin, "%d", &data)`
(format string `DAT_00102008 = "%d"`). It validates only `data >= 0`, then
executes `buffer[data] = 1` on a 10-element stack `int` buffer (40 bytes =
`local_48[16] + local_38[16] + local_28[8]` in the decompilation). There is no
upper-bound check, so any `data >= 10` writes past the buffer — CWE-129 (improper
array-index validation) leading to CWE-121 (stack-based buffer overflow). The
single-iteration `for (i=0;i<1;i++)` loops are the Juliet "_17" control-flow
variant and are kept as-is.

## Key inferences
- `FUN_0010128d` seeds the RNG (`srand(time(NULL))`), prints the "Calling bad()..."
  / "Finished bad()" banners, and calls `bad()`. It is the program's `main`
  (reached from `_start`/`__libc_start_main`). The RNG seed is unused by `bad()`
  in this case but is part of the standard Juliet `main`.
- The print helpers were identified from their format strings:
  `"%d\n"`, `"%hd\n"`, `"%f\n"`, `"%ld\n"` (x2: long and long long),
  `"%zu\n"`, `"%02x\n"` (char and byte variants), `"%ls\n"`, `"%u\n"`, `"%g\n"`,
  `"%d -- %d\n"`, and a raw `"%02x"` hex-dump loop.
- `decodeHexChars` / `decodeHexWChars` use `isxdigit`-style classification
  (`__ctype_b_loc()[c] & 0x1000` == `_ISxdigit`) and `sscanf("%02x")` /
  `swscanf(L"%02x")` (formats `DAT_00102098 = "%02x"`, `DAT_001020a0 = L"%02x"`).
- `FUN_00101743/0174e/00101759` are `globalReturnsTrue/False/TrueOrFalse`.
- `FUN_00101777`–`FUN_001017ee` (18 functions) are each a single `ret`
  (size 7 bytes, no body). Reconstructed as empty `stub_NN()` functions.

## Uncertainties
- Exact original local-variable layout is not recoverable from a stripped binary.
  The reconstruction uses a natural `int buffer[10]` plus loop counters; the
  compiler is free to place them differently than the original frame.
- `printWcharLine` (`FUN_00101460`) builds a 2-element wchar array `{ch, 0}` and
  prints with `"%ls"`; reconstructed accordingly.
- The 18 empty stubs' original source identities are unknown (likely unused
  good()/sink bodies). They are behaviorally inert, so their exact names don't
  affect behavior.

## Omitted functionality
- CRT/runtime boilerplate (`_start`/entry, `_DT_INIT`, `_DT_FINI`, `_INIT_0`,
  `_FINI_0`, register/deregister_tm_clones, frame_dummy) and PLT thunks are not
  reconstructed — they are toolchain-generated, not application-defined. `main`
  stands in for the program entry.
- No `good`-path functions exist to reconstruct.

## Significant differences from Ghidra output
- Ghidra models the buffer as three untyped locals (`undefined1[16]`, `[16]`,
  `undefined8`). The reconstruction expresses this as `int buffer[10]`, which is
  the clear source intent and produces identical in-range behavior.
- Decompiled helpers take raw `long`/`undefined8` pointers; reconstruction uses
  proper typed parameters (`const char *`, `const int *`, `size_t`, etc.).

## Validation summary
Compiles clean (`-Wall -Wextra`, no warnings). In-range indices (0,5,9), the
negative case (-1), and the non-numeric case ("abc") produce byte-identical
output to the original. Large OOB index (100000) segfaults in both. A minimal
OOB index (10) survives in the original (clobbers padding) but trips the stack
canary in the reconstruction — a frame-layout difference, not a logic difference;
the vulnerable write is identical in both. See `validation/behavioral_tests.txt`.

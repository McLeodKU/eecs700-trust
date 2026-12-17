# Reconstruction Notes — CWE415_Double_Free__malloc_free_char_34

## Approach
Imported the stripped x86-64 PIE ELF into Ghidra (MCP), ran auto-analysis,
enumerated all 47 non-external / non-thunk functions, and decompiled each
with the native Ghidra decompiler (output preserved verbatim in
`ghidra/decompiled.c`). The reconstruction in `claude/reconstructed.c` is an
independent, coherent rewrite driven by the decompiled control/data flow and
the recognizable Juliet `std_testcase` support-library shapes — not a copy of
Ghidra's output.

## Program model
- **Bad-only build.** `main` (`FUN_00101253`) seeds `srand(time(NULL))`,
  prints `"Calling bad()..."`, calls `bad`, prints `"Finished bad()"`.
  No `good()` / `goodG2B` / `goodB2G` variant exists in the binary.
- **Vulnerability — CWE-415 double free** in `bad` (`FUN_001011f9`):
  `malloc(100)`; `exit(-1)` on NULL; then `free(ptr)` called **twice** on
  the same pointer. Preserved intentionally.

## Inferred names / assumptions
- Binary is stripped; all names (`bad`, `main`, `printLine`,
  `printIntLine`, …, `decodeHexChars`, `decodeHexWChars`,
  `globalReturnsTrue/False/TrueOrFalse`) are **inferred** from signatures,
  format strings, and the standard Juliet support library. Addresses are
  recorded in `ghidra/function_inventory.csv` for traceability.
- `decodeHexChars` (`FUN_0010156e`): the mask `& 0x1000` tested against the
  `__ctype_b_loc()` table is the glibc `_ISxdigit` bit; interpreted as an
  isxdigit check over character pairs, parsed with `sscanf(..,"%2x"..)`.
  The wide variant (`FUN_0010164e`) uses `iswxdigit` + `swscanf`.
- `printLongLongLine` (`FUN_001013a8`) prints with `%ld` in this build —
  identical body to `printLongLine`; reproduced as-is rather than "fixed".

## Uncertainties
- The decode helpers' exact format-string constants (`DAT_0010206c`,
  `DAT_00102074`) were not dumped byte-for-byte; `"%2x"` / `L"%2x"` is the
  behavioral interpretation consistent with the Juliet source family.
- The "_34" variant normally routes the pointer through a helper
  (`badSource`/`badSink` or a struct), but that indirection is optimized
  away in the image; only `malloc` + two `free`s survive, which is what is
  reconstructed.

## Omitted functionality
- **7 C-runtime functions** (`_DT_INIT`, `_DT_FINI`, `entry`/`_start`,
  `_FINI_0`, and the TM-clone/frame-dummy stubs `FUN_00101020`,
  `FUN_00101140`, `FUN_00101170`) are decompiled and listed but not
  reconstructed — they are CRT scaffolding, not application logic.
- **15 empty 7-byte `ret` stubs** (`FUN_0010173d`…`FUN_001017b4`) decompile
  to `return;` with no observable behavior. Their original source purpose is
  unknown; they are noted in the inventory and omitted from the rewrite.

## Differences from Ghidra output
- Untyped `undefined`/`long`/pointer-arithmetic signatures were given
  meaningful C types (e.g. `size_t`, `wchar_t *`, `const char *`).
- `printWcharLine` (`FUN_00101426`): Ghidra shows two stack locals assembled
  into a buffer printed with `%ls`; reconstructed as a 2-element
  `wchar_t buf[2]` with a NUL terminator — same observable output.
- Behavior (control flow, calls, the double free) is preserved; no
  vulnerability was fixed.

## Validation summary
- Compiles cleanly with gcc 13.3.0 `-Wall -Wextra` (only the expected
  `-Wuse-after-free` warning on the intentional double free).
- Runtime behavior matches the original exactly on the sole reachable path:
  both abort with `free(): double free detected in tcache 2`, exit 134.
  See `validation/`.

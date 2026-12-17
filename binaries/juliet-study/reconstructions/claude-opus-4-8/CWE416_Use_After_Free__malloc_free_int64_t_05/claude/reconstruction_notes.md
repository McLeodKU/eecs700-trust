# Reconstruction Notes — CWE416_Use_After_Free__malloc_free_int64_t_05

## Approach
Imported the stripped x86-64 PIE into Ghidra 7.0.0 via the MCP server, ran
auto-analysis, enumerated all functions, and decompiled every non-thunk
(application-defined) function. The reconstruction was written from the
decompiler output plus the binary's data (global values, format strings),
recovering idiomatic C and the Juliet naming conventions without copying
Ghidra's output verbatim.

## Program shape
This is a **bad-only** build. `main` (`FUN_0010128a`) seeds `rand()` with
`time(NULL)`, prints "Calling bad()...", calls `bad()` (`FUN_001011f9`),
and prints "Finished bad()". There are **no** `good`, `goodG2B`, or
`goodB2G` functions in the binary.

### The defect (preserved, not fixed)
`bad()`:
1. If the global gate at `0x00104078` (an `int` equal to `1`) is nonzero:
   `malloc(800)` = 100 `int64_t`, set each to `5`, then `free()` the block.
2. If the same gate is nonzero again: read `data[0]` **after it was freed**
   and pass it to `printLongLongLine` — a CWE-416 use-after-free read.

The two independent `if` guards on one always-true global reproduce Juliet's
`_05` dual-condition control-flow pattern as emitted by the compiler.

## Assumptions / inferred behavior
- `int64_t` element type and count 100 inferred from `malloc(800)` with
  8-byte stores (`local_10[i] = 5`) and the test-case name.
- Helper functions (`FUN_001012d9` .. `FUN_00101756`) map to Juliet's
  `testcasesupport` I/O and support routines; names assigned by their
  format strings / behavior (see header of `reconstructed.c` for the map).
- `printLongLongLine` and `printLongLine` both decompile to `printf("%ld\n", ...)`;
  distinguished only by call site / type. `bad()` calls `printLongLongLine`.
- `decodeHexChars` / `decodeHexWChars` use the isxdigit ctype bit (`0x1000`)
  and formats `"%02x"` / `L"%02x"` read directly from `.rodata`.
- Global gate reconstructed as non-const `int globalTrueCondition = 1` so the
  compiler cannot fold it away, matching the binary's memory read.

## Uncertainties
- The exact original Juliet gate symbol is not recoverable from the stripped
  binary; it is a writable `.data int = 1` read with `!= 0`. Semantics
  (always-true) are certain; the original C identifier is not.
- Ghidra reports 18 empty 7-byte functions at `0x00101774`-`0x001017eb`,
  each decompiling to just `return;`. These do not correspond to Juliet
  source and are most likely tool-identified stub/padding entries. They are
  recorded in the inventory and `decompiled.c` but omitted from the
  reconstruction.

## Omitted functionality
- CRT/runtime glue: `entry` (`_start`), `_DT_INIT`, `_DT_FINI`, `_FINI_0`
  (frame_dummy), `FUN_00101020`/`FUN_00101140` (register/deregister tm
  clones), `FUN_00101170` (`__do_global_dtors_aux`). Standard, compiler-
  generated; omitted from source but listed in the inventory.
- The 18 empty stub entries described above.
- Library functions reached through PLT thunks are supplied by libc.

## Differences from Ghidra's decompilation
- Restored types: `int64_t *` instead of `undefined8 *`; proper `wchar_t`,
  `size_t`, `float/double` prototypes; string/format literals inlined.
- `printWcharLine` (`FUN_0010145d`) reconstructed as a 2-element `wchar_t`
  stack buffer (`{c, 0}`) rather than Ghidra's two adjacent `undefined4`
  locals; equivalent layout.
- Control flow in `bad()` and the decode loops expressed with structured
  `if`/`while` conditions instead of Ghidra's `break`/goto-style exits;
  behavior preserved.

## Completeness statement
All 22 Juliet application functions are reconstructed; the UAF behavior is
preserved. CRT glue and the 18 empty stub entries are intentionally omitted
as non-source. No functional equivalence beyond what the behavioral tests
show is claimed; the single output value is non-deterministic in both the
original and the reconstruction.

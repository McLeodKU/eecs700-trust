# Reconstruction Notes — CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02

## Approach
The binary is a stripped x86-64 PIE ELF with no symbols for user code, so
Ghidra named every function `FUN_<addr>`. I enumerated all functions, excluded
CRT startup glue and PLT/library thunks, and decompiled the 40 remaining
application-defined functions. Function roles were inferred from their format
strings and call patterns (these match the CWE / Juliet `io.c` support helpers)
and were given descriptive names in the reconstruction only.

## Program structure (inferred)
- `main` (FUN_001012b6): `srand(time(NULL))`, prints "Calling bad()...", calls
  `bad()`, prints "Finished bad()". Only the bad path exists => built OMITGOOD.
- `bad` (FUN_001011d9): the CWE-121/CWE-805 flaw.
- A family of `printXxxLine` / `decodeHexChars` / `globalReturnsX` helpers.

## The vulnerability (preserved, not fixed)
`bad()` allocates two buffers via `alloca`: a 50-element (400-byte) buffer and a
100-element (800-byte) buffer of an 8-byte `twoIntsStruct {int; int;}`. Ghidra
rendered the alloca regions as the fixed stack arrays `auStack_4e0` (408 B) and
`auStack_810` (816 B). It then zero-initializes a 100-element source array and
`memmove`s all 800 bytes into the **50-element** destination — a 400-byte stack
overflow. The result's first struct is printed via `printStructLine` ("0 -- 0").
The reconstruction keeps the overflow intact (using `alloca`, which the compiler
confirms with a `-Wstringop-overflow` diagnostic).

## Assumptions / inferred behavior
- `twoIntsStruct` layout (two 4-byte ints, 8 bytes) is inferred from the
  `800 = 100 * 8` byte count, the `local_348[200]` int source array, the two
  alloca sizes (400 / 800), and the `"%d -- %d\n"` print format.
- The sscanf/swscanf format operands `DAT_0010206c` / `DAT_00102074` were read
  from memory as `"%02x"` and `L"%02x"` respectively.
- Helper names (printIntLine, decodeHexWChars, globalReturnsTrue, ...) are
  conventional CWE-testsuite names assigned for readability; the binary is
  stripped and carries no such names.

## Uncertainties
- **18 empty functions** at 0x1017a0–0x101817 are byte-identical do-nothing
  stubs (`push rbp; mov rbp,rsp; nop; pop rbp; ret`). Their original source
  purpose is unknown; none are reachable from `main`/`bad`. They are reproduced
  as empty stubs and are not part of the active logic.
- `printLongLongLine` (FUN_0010140b) and `printLongLine` (FUN_001013e1) both
  decompile to `printf("%ld\n", ...)`; the distinction between `long` and
  `long long` could not be recovered and is an inference from the helper set.
- Exact `alloca` vs. compiler stack-array lowering cannot be distinguished from
  the binary alone; `alloca` was chosen because it reproduces the two-buffer
  layout and the CWE805 "alloca" variant name.

## Omitted functionality
- CRT/runtime functions (`_start`/entry, `_DT_INIT`, `_FINI_0`, `_INIT_0`,
  `_DT_FINI`, `deregister_tm_clones`, `register_tm_clones`, the `.plt[0]` stub)
  and all external library thunks (puts, printf, memmove, rand, srand, time,
  wprintf, sscanf, swscanf, iswxdigit, __ctype_b_loc, __cxa_finalize, ...) were
  intentionally not reconstructed; they are standard and not application code.

## Differences from Ghidra output
- Ghidra shows `alloca` buffers as fixed stack arrays and uses `undefined`
  types, raw pointer arithmetic, and `&DAT_...` format references. The
  reconstruction restores a named `twoIntsStruct`, real `alloca` calls, and
  concrete format strings, while preserving control/data flow and the overflow.
- `printWcharLine` is written with an explicit 2-element `wchar_t` buffer to
  reproduce Ghidra's two stack slots (`local_10`, `local_c=0`).

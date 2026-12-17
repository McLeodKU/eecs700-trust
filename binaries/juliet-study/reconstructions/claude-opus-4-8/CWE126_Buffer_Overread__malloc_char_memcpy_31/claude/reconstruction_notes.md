# Reconstruction Notes — CWE126_Buffer_Overread__malloc_char_memcpy_31

## Approach
- Imported the stripped x86-64 PIE ELF into Ghidra (12.1.3) via the Ghidra MCP
  server and ran auto-analysis.
- Enumerated all functions; separated 39 PLT/thunk imports from 47 non-thunk
  (application-defined) functions.
- Decompiled every non-thunk function with Ghidra and saved the native output
  verbatim to `ghidra/decompiled.c`.
- Reconstructed a coherent, compilable C program from the decompilation plus
  behavioral inference, assigning meaningful names based on observable behavior
  and the standard Juliet `std_testcase` support library.

## Program structure (inferred)
- `entry` (`_start`) -> `__libc_start_main(FUN_001013e8, ...)`, so
  `FUN_001013e8` is `main`.
- `main` seeds `srand(time(NULL))`, prints `"Calling bad()..."`, calls
  `bad()` (`FUN_00101329`), prints `"Finished bad()"`, returns 0.
- This is a **bad-only build**: no `good()` / `goodG2B` / `goodB2G` functions
  are present or reachable.

## The CWE-126 defect (preserved, in `bad()` / FUN_00101329)
1. `malloc(0x32)` = 50-byte heap buffer; filled with 49 `'A'` (`memset 0x31`)
   plus a NUL terminator at index 49.
2. A stack buffer (`char local_88[99]` in Ghidra; reconstructed as
   `char dest[100]`) is filled with `'C'` and NUL-terminated.
3. `strlen(dest)` returns the length of the **destination** (99), not the
   source.
4. `memcpy(dest, data, 99)` copies 99 bytes out of the **50-byte** source
   allocation — a heap buffer over-read of ~49 bytes past the allocation
   (CWE-126). This is left intact and not fixed.

## Assumptions / inferred behavior
- The 17 `print*Line` helpers and 2 `decodeHex*` helpers match the well-known
  Juliet `std_testcase_io` routines; format strings and shapes are taken
  directly from the decompiler output (`"%d\n"`, `"%02x"`, `"%ls\n"`, etc.).
- `FUN_001018e6/f5/904` are `globalReturnsTrue/False/TrueOrFalse`.
- Destination buffer declared as `dest[100]` in the reconstruction: Ghidra
  reports `local_88[99]` with a separate `local_25` byte immediately after;
  these are contiguous (−0x88 .. −0x25) and together represent the original
  100-byte source buffer, so the NUL written by `local_25 = 0` is the
  terminator at index 99. Behavior is unchanged.

## Uncertainties
- Exact original size of the destination buffer (99 vs 100) cannot be proven
  from the stripped binary; chosen as 100 to keep `strlen == 99` and preserve
  observed output. Does not affect the over-read.
- The two writes `local_25 = 0` in `bad()` are reproduced as redundant NUL
  terminations; their precise source-level intent is unknown.

## Omitted functionality
- CRT/compiler-generated runtime glue is not fully reconstructed: the PLT
  resolver stub (`FUN_00101020`), `deregister_tm_clones`/`register_tm_clones`
  (`FUN_00101270`/`FUN_001012a0`), `__do_global_dtors_aux` (`_FINI_0`),
  `frame_dummy`, and `_DT_INIT`/`_DT_FINI`. These are provided by the toolchain
  at link time and are not part of the test-case logic. The reconstruction
  relies on the standard C runtime to supply equivalents.
- **18 trivial functions** `FUN_00101926 .. FUN_001019e1` each decompile to a
  bare `return;`. They are referenced only through a function-pointer/data
  table in the binary. Their original source semantics cannot be recovered;
  they are reconstructed as empty stub functions to preserve their presence.

## Differences from Ghidra's decompilation
- Added standard headers, meaningful function/variable names, and explicit
  buffer-size constants.
- Collapsed Ghidra's `undefined`/`undefinedN` types to concrete C types
  consistent with the observed printf conversions and libc prototypes.
- `printWcharLine` (`FUN_001015e3`): Ghidra prints a 2-slot stack object via
  `printf("%ls\n", &local_10)`; reconstructed as a 2-element `wchar_t` array,
  preserving behavior.
- No functional changes were made to resolve warnings; the unused-function
  warnings are expected because the helpers are not called in a bad-only build.

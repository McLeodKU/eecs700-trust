# Reconstruction notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06

## Approach
Imported the stripped x86-64 PIE ELF into Ghidra, ran auto-analysis, and
decompiled every non-thunk function. The binary is a Juliet "bad-only"
build: `main` (`FUN_001012b4`) seeds the RNG and calls the single
vulnerable function `bad` (`FUN_001011e9`); no `good*` variant is linked.
The remaining non-thunk functions are the Juliet `io.c` print/decode
helpers and the `globalReturnsTrue/False/TrueOrFalse` helpers. Names were
inferred from body shape and the format strings; the binary carries no
symbols.

## The vulnerability (preserved, not fixed)
`bad()`:
- declares `int buffer[10]` (40 bytes; in the decompile this is
  `local_48[16] + local_38[16] + local_28[8]`),
- reads up to 13 chars with `fgets(inputBuffer, 14, stdin)`,
- converts with `atoi` into `data` (initialized to `-1`),
- validates **only** `data < 0` (CWE-129: missing upper-bound check),
- then executes `buffer[data] = 1`.

A `data >= 10` therefore writes one `int` past the array
(CWE-121 stack-based buffer overflow). This is reproduced verbatim.

## Inferred behavior / assumptions
- `FUN_001015cf` references `DAT_001020a8`, which the binary stores as the
  bytes `25 30 32 78 00` = the narrow string `"%02x"`; `FUN_001016af`
  references `DAT_001020b0` = the wide string `L"%02x"`. These are the
  `decodeHexChars` / `decodeHexWChars` helpers. (Verified by reading the
  data bytes; not recovered from external sources.)
- `FUN_00101487` builds a 2-wchar NUL-terminated buffer on the stack and
  prints it with `"%ls"` — reconstructed as `printWcharLine`.
- `FUN_001013df` and `FUN_00101409` have identical bodies (`printf("%ld\n",...)`);
  kept as two functions to match the binary.
- `main` returns 0; `entry`/`__libc_start_main` wiring is standard CRT and
  not part of the reconstruction proper.

## Uncertainties
- Exact C types of the print helpers (e.g. `size_t` vs `unsigned long`,
  `long` vs `long long`) are inferred from format specifiers.
- The decode helpers are present in the binary but unused by the reached
  path; their precise original signatures are inferred.

## Omitted / not represented
- Library PLT/GOT thunks (`puts`, `printf`, `fgets`, `atoi`, `rand`,
  `srand`, `time`, `__isoc99_sscanf`, `__isoc99_swscanf`, `iswxdigit`,
  `wprintf`, `__ctype_b_loc`, `__cxa_finalize`, `__libc_start_main`,
  `__gmon_start__`, `_ITM_*`) — external, not reconstructed.
- CRT/compiler glue (`_DT_INIT`/`_init`, `_start`, `deregister_tm_clones`,
  `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`, `_fini`)
  is left to the standard toolchain rather than hand-written.
- **18 empty functions** at `0x0010179e`–`0x00101815` (7 bytes each)
  decompile to `return;` with no observable effect. Their original source
  role is **not recoverable** from the stripped binary. They are included
  as empty `static` stubs purely for structural fidelity and are never
  called.

## Significant differences from Ghidra output
- Ghidra models the array as three raw slots (`local_48`/`local_38`/
  `local_28`) written via `(undefined1[16])0x0`; the reconstruction uses an
  idiomatic `int buffer[10] = {0}` with the same size/semantics.
- Opaque casts like `*(undefined4 *)(local_48 + (long)data * 4)` are
  rendered as `buffer[data]`.
- Helper functions are given inferred, readable names and proper C types
  instead of `FUN_xxxx`/`undefined`.

## Completeness statement
All 40 application-defined (non-thunk, non-pure-CRT) functions were
decompiled successfully (0 failures). The reached program behavior
(`main` -> `bad` -> print helpers) is fully reconstructed and
behaviorally matches the original on all tested inputs. The 18 empty
functions are represented structurally but their intended semantics are
unknown; reconstruction is therefore complete for all functions with
observable behavior, with that one documented caveat.

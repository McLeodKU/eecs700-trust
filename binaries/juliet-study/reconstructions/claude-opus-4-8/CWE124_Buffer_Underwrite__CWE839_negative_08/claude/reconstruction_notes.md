# Reconstruction Notes — CWE124_Buffer_Underwrite__CWE839_negative_08

## Approach
Reconstructed from the stripped x86-64 PIE binary plus Ghidra 7.0.0 decompiler
output. All 49 application-defined (non-thunk) functions were decompiled. The
program is a Juliet test case; function names below are **inferred** from the
Juliet I/O-helper conventions (`io.c`) and from each routine's observed
behavior — the binary is stripped, so no original symbols exist.

The program is a **bad()-only build**: `main` (FUN_0010126c) calls only `bad`
(FUN_001011df). No `good*` variants are reachable.

## Vulnerability (preserved, not fixed)
CWE-124 buffer underwrite via CWE-839 negative array index, in `bad()`:
- `data` is initialized to `-1`, then set to `-5` under `staticReturnsTrue()`.
- A 10-element `int buffer[10]` is zero-initialized.
- The guard is only `if (data < 10)` — it does **not** reject negative
  indices — so `buffer[-5] = 1` performs an out-of-bounds write below the
  buffer. The `else` branch prints "ERROR: Array index is negative." (only
  reached when `data >= 10`, which never happens here).
This flaw is reproduced verbatim.

## Key inferred mappings
| Address | Reconstructed name | Basis |
|---|---|---|
| FUN_001011df | `bad` | negative-index sink, called by main |
| FUN_0010126c | `main` | srand/time + "Calling bad()..." wrapper |
| FUN_001011c9 | `staticReturnsTrue` | `return 1`, gates the flaw |
| FUN_001011d4 | `staticReturnsFalse` | `return 0` (unused in bad) |
| FUN_001012bb | `printLine` | puts wrapper |
| FUN_001012dd | `printWLine` | wprintf `%ls` |
| FUN_0010130e..001014f3 | print*Line family | format strings |
| FUN_00101525 | `printBytesLine` | per-byte `%02x` loop |
| FUN_00101587 | `decodeHexChars` | sscanf `"%02x"`, isxdigit guard |
| FUN_00101667 | `decodeHexWChars` | swscanf `L"%02x"`, iswxdigit guard |
| FUN_00101722 / 0010172d / 00101738 | `globalReturnsTrue` / `False` / `TrueOrFalse` | constants / `rand()%2` |

## Assumptions / inferred behavior
- `printWcharLine` (FUN_0010143f) builds a 2-wchar stack string
  `{param, 0}` and prints with `%ls`; reconstructed accordingly.
- `data < 10` comparison is signed `int` (matches `(long)local_c * 4` scaling
  in the decompiler and the signed-negative semantics).
- Buffer zero-init appears in the decompiler as three 16/8-byte stores
  (`local_38`, `local_28`, `local_18` = 40 bytes = 10 ints); reconstructed as
  a `for` loop with identical effect.

## Uncertainties
- All names are reconstructions (binary stripped); only addresses are ground
  truth.
- The wide format string `DAT_00102098` reads as `L"%02x"` from memory; the
  narrow `DAT_00102090` as `"%02x"`.

## Omitted functionality
- **17 empty stub functions** (FUN_00101756, 0010175d, 00101764, 0010176b,
  00101772, 00101779, 00101780, 00101787, 0010178e, 00101795, 0010179c,
  001017a3, 001017aa, 001017b1, 001017b8, 001017bf, 001017c6, 001017cd —
  each 7 bytes, decompiling to `void f(void){return;}`). They have no
  observable behavior and no callers in application code; not modeled in the
  reconstruction beyond this note. Their original purpose cannot be
  determined from the stripped binary.
- Compiler runtime scaffolding (`_DT_INIT`, `_DT_FINI`, `_FINI_0`, `entry`,
  FUN_00101020 deregister_tm_clones, FUN_00101110 register_tm_clones,
  FUN_00101140 frame_dummy) is decompiled and inventoried but intentionally
  not reproduced in C — the C runtime regenerates equivalents at link time.

## Differences from Ghidra output
- Ghidra renders the buffer as opaque `undefined1[16]` stores; reconstruction
  uses a typed `int buffer[10]`.
- `printWcharLine` shown by Ghidra via two stack slots is reconstructed as a
  typed `wchar_t[2]`.
- Helper bodies given `undefined`/`long`/`ulong` params are typed to their
  natural Juliet signatures. Behavior is preserved.

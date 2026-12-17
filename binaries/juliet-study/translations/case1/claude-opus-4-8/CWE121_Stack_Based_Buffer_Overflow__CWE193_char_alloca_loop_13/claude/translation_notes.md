# Translation notes — CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13

## Approach & program behavior
The binary is a stripped x86-64 PIE ELF produced from a Juliet test case compiled
with `OMITGOOD` (only the "bad" path is present). `main` (`FUN_001012cf`) seeds the
C PRNG with `srand(time(NULL))`, prints `"Calling bad()..."`, calls `bad()`
(`FUN_001011d9`), prints `"Finished bad()"`, and returns 0.

`bad()` reproduces the CWE193 off-by-one that becomes a CWE121 stack overflow:
- `dataBadBuffer = alloca(10)` — 10-byte destination (the undersized buffer).
- `dataGoodBuffer = alloca(11)` — 11-byte buffer, allocated but unused on this path.
- `data = dataBadBuffer`.
- `source[11] = "AAAAAAAAAA"` — 10 `'A'` characters plus a NUL = 11 bytes.
- `for (i = 0; i < strlen(source)+1; i++) data[i] = source[i];` — 11 iterations
  (indices 0..=10) writing 11 bytes into the 10-byte buffer: one byte past the end.
- `printLine(data)`.

The remaining application functions are the `io.c` helpers and the global sentinels
compiled into every Juliet program; none are reachable from `main` in this build.

## Function mapping (Ghidra -> Rust)
| Ghidra | Rust | Role |
|--------|------|------|
| FUN_001011d9 | `bad` | vulnerable off-by-one copy |
| FUN_001012cf | `main` | entry: srand, call bad |
| FUN_0010131e | `print_line` | printLine(char*) |
| FUN_00101340 | `print_wline` | printWLine |
| FUN_00101371 | `print_int_line` | printIntLine |
| FUN_00101398 | `print_short_line` | printShortLine |
| FUN_001013c3 | `print_float_line` | printFloatLine |
| FUN_001013fa | `print_long_line` | printLongLine |
| FUN_00101424 | `print_long_long_line` | printLongLongLine ("%ld") |
| FUN_0010144e | `print_size_t_line` | printSizeTLine |
| FUN_00101478 | `print_hex_char_line` | printHexCharLine |
| FUN_001014a2 | `print_wchar_line` | printWcharLine |
| FUN_001014d8 | `print_unsigned_line` | printUnsignedLine |
| FUN_001014ff | `print_hex_unsigned_char_line` | printHexUnsignedCharLine |
| FUN_00101529 | `print_double_line` | printDoubleLine ("%g") |
| FUN_00101556 | `print_struct_line` | printStructLine |
| FUN_00101588 | `print_bytes_line` | printBytesLine |
| FUN_001015ea | `decode_hex_chars` | decodeHexChars |
| FUN_001016ca | `decode_hex_wchars` | decodeHexWChars |
| FUN_00101785 | `global_returns_true` | returns 1 |
| FUN_00101790 | `global_returns_false` | returns 0 |
| FUN_0010179b | `global_returns_true_or_false` | rand()%2 |
| FUN_001017b9 … FUN_00101830 (18 fns) | `empty_stub_*` | bodiless `return;` stubs |

All 40 application-defined functions decompiled and translated (count matches).

## The unsafe operation and what happens to it in Rust
Original defect: `data[10] = source[10]` writes one byte beyond a 10-byte `alloca`
buffer — a stack buffer overflow (CWE121), rooted in an off-by-one loop bound
(CWE193).

In the Rust port the destination is a `Vec<u8>` of length 10 (modeling `alloca(10)`;
buffer size preserved exactly). The copy loop runs `for i in 0..=strlen` and, at
`i == 10`, executes `data[10] = source[10]`. **Safe Rust performs a runtime bounds
check and panics** (`index out of bounds: the len is 10 but the index is 10`,
exit code 101) *before* any memory outside the buffer is touched.

**Verdict: the memory-safety defect is NEUTRALIZED.** Mechanism: Rust's slice/Vec
bounds checking converts the out-of-bounds store into a deterministic panic. No
unsafe memory access occurs; the undefined behavior of the original is eliminated.

## `unsafe` blocks
None. The entire program is expressible in safe Rust; no `unsafe` was used or needed.

## Assumptions & inferred behavior
- **Buffer size (10):** `alloca` is dynamic and the decompiler rendered the two
  stack slots as fixed arrays of 32 and 37 bytes (frame-alignment artifacts, not
  the logical allocation sizes). The logical size of the overflowed buffer is
  inferred from the copy semantics: the loop writes `strlen("AAAAAAAAAA")+1 = 11`
  bytes and this is the *bad* case, so the buffer must be exactly one byte too
  small, i.e. 10. This matches the CWE193 off-by-one pattern. Modeled as a 10-byte
  `Vec`.
- **PRNG:** `srand`/`rand`/`time` are stubbed with a simple LCG seeded from the
  wall clock. In this OMITGOOD build the only `rand` consumer
  (`global_returns_true_or_false`) is unreachable, so PRNG output is not observable;
  bit-exact glibc behavior is unnecessary and not reproduced.
- `print_line` takes `Option<&str>` to preserve the original NULL guard.

## Uncertainties / differences from Ghidra output
- The 18 `FUN_001017b9..00101830` functions decompile to empty `return;` bodies.
  They are reproduced as empty Rust fns; their original source role is unclear
  (likely compiled-in stubs / optimized-away helpers) but they have no observable
  effect.
- `decode_hex_chars`/`decode_hex_wchars` reproduce the structure of the decompiled
  loops (hex-digit validation + per-byte decode); exact `sscanf`/`swscanf` format
  strings (`DAT_0010206c`, `DAT_00102074`) were not resolved but are `%c`/`%lc`-style
  single-char hex reads. These functions are dead code in this build.
- Observable-behavior divergence on the bad path (panic+exit 101 vs. silent
  completion+exit 0) is the intended Q2 result of safe-Rust neutralization, not a
  translation error.

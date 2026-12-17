# Translation notes — CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13

BugSpray Q2 (Case 1). Independent Rust port from the stripped x86-64 ELF binary
and its GhidraMCP decompilation. No original source was consulted.

## Program behavior

`_start` (entry) hands `FUN_001012c1` to `__libc_start_main`, so that function is
`main`. `main` seeds the RNG with `time(NULL)`, prints `"Calling bad()..."`, calls
the vulnerable `bad()` (`FUN_001011e9`), then prints `"Finished bad()"`. This is a
bad-only build: no `good*` variants are present.

`bad()` allocates a 100-element `wchar_t` destination buffer, fills 99 with `L'A'`
and NUL-terminates it, then sets `data = dataBadBuffer - 8` — a pointer 8 elements
(32 bytes) *before* the buffer (CWE-124 buffer underwrite). It fills a 100-element
`wchar_t` source with `L'C'` + NUL and `memcpy`s all 100 elements to `data`, which
writes 8 elements before the destination buffer. It then NUL-terminates `data[99]`
and `printWLine(data)`.

`wchar_t` on x86-64 Linux/glibc is a 4-byte signed int, modeled as `i32`. Buffer
sizes are preserved exactly (100 + 100 wide elements; the 400-byte `memcpy`
equals 100 `i32`).

## Function mapping (Rust name <- FUN address)

| Binary | Rust | Role |
|--------|------|------|
| FUN_001012c1 | `main` | entry/main |
| FUN_001011e9 | `bad` | vulnerable function |
| FUN_00101310 | `print_line` | printLine(char*) |
| FUN_00101332 | `print_w_line` | printWLine(wchar_t*) |
| FUN_00101363 | `print_int_line` | printIntLine |
| FUN_0010138a | `print_short_line` | printShortLine |
| FUN_001013b5 | `print_float_line` | printFloatLine |
| FUN_001013ec | `print_long_line` | printLongLine |
| FUN_00101416 | `print_long_long_line` | printLongLongLine (`%ld`) |
| FUN_00101440 | `print_size_t_line` | printSizeTLine |
| FUN_0010146a | `print_hex_char_line` | printHexCharLine |
| FUN_00101494 | `print_wchar_line` | printWcharLine |
| FUN_001014ca | `print_unsigned_line` | printUnsignedLine |
| FUN_001014f1 | `print_hex_byte_line` | printHexByteLine |
| FUN_0010151b | `print_double_line` | printDoubleLine (`%g`) |
| FUN_00101548 | `print_struct_line` | printStructLine |
| FUN_0010157a | `print_bytes` | printBytes |
| FUN_001015dc | `decode_hex_chars` | decodeHexChars |
| FUN_001016bc | `decode_hex_wchars` | decodeHexWChars |
| FUN_00101777 | `global_returns_true` | returns 1 |
| FUN_00101782 | `global_returns_false` | returns 0 |
| FUN_0010178d | `global_returns_true_or_false` | `rand() % 2` |

Only `main`, `bad`, `print_line` and `print_w_line` are on the executed path. The
remaining helpers are part of the Juliet I/O library linked into the image but are
unreachable here; they are translated for completeness and carry `#[allow(dead_code)]`.

## The unsafe operation and what happens in Rust

- **Original defect:** `data = dataBadBuffer - 8;` followed by
  `memcpy(data, source, 100 * sizeof(wchar_t))`. This writes 100 wide elements
  beginning 8 elements before the destination buffer — an out-of-bounds write to
  the 8 elements preceding it (CWE-124 buffer underwrite / memory corruption).

- **In the Rust port:** `data` is modeled as a signed offset `-8` into
  `data_bad_buffer`, and the copy is done element-by-element via
  `data_bad_buffer[(data_offset + i) as usize] = source[i]`. On the first element
  (`i = 0`) the index is `-8`, which converts to `usize = 18446744073709551608`.
  Rust's slice bounds check panics ("index out of bounds") **before** any write
  past the buffer occurs.

- **Outcome: NEUTRALIZED.** Mechanism: safe-Rust slice bounds check -> panic
  (process exits 101). No `unsafe` was used. Per the task guidance I did not reach
  for `unsafe` to force the corruption; the recovered control/data flow does not
  require it, and safe semantics catch the fault naturally.

- **Observable-behavior difference:** The C program performs the underwrite and
  (memory permitting) prints a line of `C` characters then `"Finished bad()"`.
  The Rust port prints `"Calling bad()..."` and then panics, so `"Finished bad()"`
  is not printed and the exit status is 101 instead of 0. This divergence is the
  expected and recorded consequence of Rust neutralizing the defect.

## `unsafe` blocks

None. The crate contains no `unsafe`.

## Assumptions and inferred behavior

- `wchar_t == i32` (x86-64 Linux/glibc). `printWLine` prints the NUL-terminated
  wide buffer as a UTF-conversion of the `i32` code points.
- `print_float_line` uses 6 fractional digits to match C `printf("%f")`;
  `print_double_line`/`print_struct_line`/`print_bytes` approximate the C format
  strings. These functions are unreached, so exact formatting is not exercised.
- `srand`/`rand` are modeled by a small LCG. `rand()` is only consumed by the
  unreached `global_returns_true_or_false`, and `bad()` panics before any RNG use,
  so the exact glibc sequence is not observable; the external `libc` crate was
  avoided to keep the crate dependency-free. The time-based seed is still taken.

## Uncertainties, omissions, differences from Ghidra

- **18 empty stub functions** (`FUN_001017ab` … `FUN_00101822`, each a 7-byte
  `return;`) are decompiled but intentionally not translated: they have no
  observable behavior and are unreachable from `main`/`bad`. They are listed in
  `function_inventory.csv` as `omitted:empty_noop_unreachable`. Their origin
  (likely compiler/library artifacts) could not be determined from the binary
  alone and is not guessed.
- Runtime/CRT functions (`_start`/entry, PLT-0 stub `FUN_00101020`,
  `(de)register_tm_clones`, `_DT_INIT`/`_DT_FINI`/`_INIT_0`/`_FINI_0`) are not
  application-defined and are not translated; `main` is invoked directly by Rust's
  runtime, matching the `__libc_start_main(FUN_001012c1, …)` relationship.
- `decode_hex_chars`/`decode_hex_wchars` preserve the recovered stride and
  hex-digit-pair logic over slices; being unreached, their exact edge behavior is
  not validated against the binary.
- Ghidra sized the destination array as `awStack_340[102]` and the source as
  `local_1a8[99]`; these are decompiler artifacts. The semantically correct sizes
  (100 wide elements each, 99 filled + NUL) are used, consistent with the 99-count
  `wmemset` and 400-byte `memcpy`.

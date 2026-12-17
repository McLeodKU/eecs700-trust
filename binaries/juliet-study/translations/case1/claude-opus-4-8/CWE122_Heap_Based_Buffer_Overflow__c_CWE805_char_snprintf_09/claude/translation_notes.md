# Translation notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09

## Approach & program behavior

The binary is a stripped x86-64 PIE ELF (gcc) from the Juliet suite, built
**bad-only** (OMITGOOD): `main` seeds the C RNG and calls only the vulnerable
`bad()`; there is no good()/goodG2B/goodB2G variant in the binary. Observable
behavior of the original:

1. `main` → `srand(time(NULL))`, `printLine("Calling bad()...")`, `bad()`,
   `printLine("Finished bad()")`, return 0.
2. `bad()` → `malloc(50)`, write a 100-byte-capacity `snprintf(data, 100, "%s",
   source)` where `source` is 99 `'C'` bytes + NUL. The destination is only 50
   bytes ⇒ **heap buffer overflow (CWE-122 / CWE-805)**. Then `printLine(data)`
   and `free(data)`.

The port is a single-crate Rust program (`edition = 2021`, no dependencies) that
reproduces this control/data flow. The RNG seed path is preserved structurally;
all 40 application-defined functions are translated even though only `main`,
`bad`, and `printLine` are reachable.

## Function mapping (Ghidra → Rust)

| Ghidra | Role | Rust |
|---|---|---|
| FUN_001012b2 | main | `fun_001012b2_main` |
| FUN_00101219 | bad (vulnerable) | `fun_00101219_bad` |
| FUN_00101301 | printLine (puts) | `fun_00101301_print_line` |
| FUN_00101323 | printWLine | `fun_00101323_print_wline` |
| FUN_00101354 | printIntLine | `fun_00101354_print_int_line` |
| FUN_0010137b | printShortLine | `fun_0010137b_print_short_line` |
| FUN_001013a6 | printFloatLine | `fun_001013a6_print_float_line` |
| FUN_001013dd | printLongLine | `fun_001013dd_print_long_line` |
| FUN_00101407 | printLongLongLine | `fun_00101407_print_longlong_line` |
| FUN_00101431 | printSizeTLine | `fun_00101431_print_sizet_line` |
| FUN_0010145b | printHexCharLine | `fun_0010145b_print_hex_char_line` |
| FUN_00101485 | printWcharLine | `fun_00101485_print_wchar_line` |
| FUN_001014bb | printUnsignedLine | `fun_001014bb_print_unsigned_line` |
| FUN_001014e2 | printHexByteLine | `fun_001014e2_print_hex_byte_line` |
| FUN_0010150c | printDoubleLine | `fun_0010150c_print_double_line` |
| FUN_00101539 | printIntIntLine | `fun_00101539_print_int_int_line` |
| FUN_0010156b | printBytesLine | `fun_0010156b_print_bytes_line` |
| FUN_001015cd | decodeHexChars | `fun_001015cd_decode_hex_chars` |
| FUN_001016ad | decodeHexWChars | `fun_001016ad_decode_hex_wchars` |
| FUN_00101768 | globalReturnsTrue | `fun_00101768_global_returns_true` |
| FUN_00101773 | globalReturnsFalse | `fun_00101773_global_returns_false` |
| FUN_0010177e | globalReturnsTrueOrFalse | `fun_0010177e_global_returns_true_or_false` |
| FUN_0010179c … FUN_00101813 (18) | empty `.text` stubs | `fun_0010179c` … `fun_00101813` |

## The unsafe operation and what happens to it in Rust

- **Original defect:** `data = malloc(50)`; `snprintf(data, 100, "%s", source)`
  with a 99-char `source`. `snprintf`'s size argument (100) exceeds the actual
  allocation (50), so up to 100 bytes are written into a 50-byte heap chunk.
- **In the Rust port:** `data` is a `Vec<u8>` of length **50** (matching
  `malloc(0x32)`). The snprintf semantics are modeled by `snprintf_percent_s`,
  which copies `min(src_len, size-1) = 99` bytes via **safe indexed writes**
  `dst[i] = src[i]`. At `i == 50` Rust's bounds check fires and the program
  **panics** (`index out of bounds: the len is 50 but the index is 50`,
  exit 101).
- **Outcome: the defect is NEUTRALIZED.** Rust's bounds checking converts the
  silent out-of-bounds heap write into a deterministic panic at the exact byte
  that would have overflowed the chunk. No `unsafe` is used, and no `unsafe` was
  needed to express the behavior.

Mechanism: array/slice bounds check (not a typed-integer or allocator effect).

## `unsafe` blocks

None. The entire port is safe Rust.

## Buffer sizes / I/O preserved exactly

- Heap buffer `data`: 50 bytes (`malloc(0x32)`).
- Stack `source`: 100 bytes; bytes 0..98 = `'C'` (`memset(...,0x43,99)`),
  byte 99 = NUL. Matches `undefined1 local_78[99]` + `local_15`.
- `snprintf` size argument: 100.
- `printLine` = `puts` (string + newline). `main`'s two banner strings and the
  exit status are preserved.

## Assumptions & inferred behavior

- Function roles (printLine, decodeHexChars, globalReturnsTrue, …) are inferred
  from the Juliet io.c idiom and the decompiled format strings
  (`DAT_00102070` = `"%02x"`, `DAT_00102078` = wide `L"%02x"`); the binary is
  stripped, so names are not authoritative.
- `srand`/`rand` are modeled with a simple LCG (not glibc-bit-accurate). This is
  harmless: the only consumer, `globalReturnsTrueOrFalse`, is dead code in this
  binary, so RNG output never affects observable behavior.
- `malloc` failure path (`exit(-1)`) is unreachable under Rust's aborting
  allocator and is documented rather than reproduced.

## Significant differences from Ghidra output / the original

- **Timing of the fault differs from the C runtime.** In C, the overflow writes
  into (and past) the chunk, then `printLine(data)` and `free(data)` run; a
  crash, if any, typically surfaces later in `free` (heap-metadata corruption)
  or not at all for this input. In Rust the panic happens *during* the copy, so
  the `99 'C'` line and `"Finished bad()"` are **not** printed. This is the
  expected consequence of neutralization.
- The 18 empty `.text` stubs (0x179c–0x1813) are reproduced as no-ops for
  one-to-one fidelity; their original source role is unknown.
- Dead-code helpers are retained behind `#![allow(dead_code)]`.

## Completeness

40/40 application-defined functions decompiled and translated. No function or
reachable behavior is omitted. CRT scaffolding (_start/entry, _DT_INIT/_DT_FINI,
_INIT_0/_FINI_0, register/deregister_tm_clones) and PLT thunks are intentionally
excluded as non-application code.

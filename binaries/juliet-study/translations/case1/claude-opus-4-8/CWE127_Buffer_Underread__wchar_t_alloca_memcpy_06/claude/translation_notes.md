# Translation Notes — CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06

BugSpray Q2 (Case 1). Source of truth: the stripped x86-64 ELF binary and its
GhidraMCP decompilation (`../ghidra/decompiled.c`). No original source was
consulted.

## Program behavior

The binary is a "bad-only" Juliet build. Control flow:

```
entry/_start -> __libc_start_main(FUN_001012ba)      (CRT glue, not translated)
FUN_001012ba = main:
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
FUN_001011e9 = bad:   CWE-127 buffer underread (see below)
```

Observable behavior: prints `Calling bad()...`, then one line produced by
`printWLine(dest)` whose contents depend on the underread, then
`Finished bad()`, and exits with status 0. No `good()` path exists in this
build (no decoy function is called from `main`).

## Function mapping (Ghidra name -> Rust)

| Ghidra        | Role                         | Rust (`claude/src`)                 |
|---------------|------------------------------|-------------------------------------|
| FUN_001012ba  | main                         | `main::main`                        |
| FUN_001011e9  | bad                          | `main::bad`                         |
| FUN_00101309  | printLine (puts)             | `io::print_line`                    |
| FUN_0010132b  | printWLine (wprintf "%ls")   | `io::print_wline`                   |
| FUN_0010135c  | printIntLine                 | `io::print_int_line`                |
| FUN_00101383  | printShortLine               | `io::print_short_line`              |
| FUN_001013ae  | printFloatLine               | `io::print_float_line`              |
| FUN_001013e5  | printLongLine                | `io::print_long_line`               |
| FUN_0010140f  | printLongLongLine ("%ld")    | `io::print_long_long_line`          |
| FUN_00101439  | printSize ("%zu")            | `io::print_size`                    |
| FUN_00101463  | printHexCharLine             | `io::print_hex_char_line`           |
| FUN_0010148d  | printWcharLine               | `io::print_wchar_line`              |
| FUN_001014c3  | printUnsignedLine            | `io::print_unsigned_line`           |
| FUN_001014ea  | printHexByteLine             | `io::print_hex_byte_line`           |
| FUN_00101514  | printDoubleLine ("%g")       | `io::print_double_line`             |
| FUN_00101541  | printStructLine              | `io::print_struct_line`             |
| FUN_00101573  | printBytes                   | `io::print_bytes`                   |
| FUN_001015d5  | decodeHexChars               | `io::decode_hex_chars`              |
| FUN_001016b5  | decodeHexWChars              | `io::decode_hex_wchars`             |
| FUN_00101770  | globalReturnsTrue            | `io::global_returns_true`           |
| FUN_0010177b  | globalReturnsFalse           | `io::global_returns_false`          |
| FUN_00101786  | globalReturnsTrueOrFalse     | `io::global_returns_true_or_false`  |

Only `print_line` and `print_wline` are reachable from the `bad` path; the
other `io` helpers are translated for completeness and marked `#[allow(dead_code)]`.

Not translated (not application-defined): CRT/linker glue
(`entry`/`_start`, `_DT_INIT`/`_init`, `_DT_FINI`/`_fini`, `_FINI_0`,
`FUN_00101020`, `FUN_00101130`, `FUN_00101160`) and 18 byte-identical 7-byte
empty stubs `FUN_001017a4..FUN_0010181b` (each `return;`, no behavior). These
are provided by the toolchain/runtime, not the Juliet test source.

## The memory-safety defect (CWE-127, buffer underread)

Recovered `bad` (decompiled):

```c
local_18 = awStack_340;            // dataBuffer = alloca(100 * sizeof(wchar_t))
wmemset(local_18, L'A', 99);
local_18[99] = L'\0';
local_10 = local_18 + -8;          // data = dataBuffer - 8   <-- underflow
wmemset(local_1a8, L'C', 99);      // dest
memcpy(local_1a8, local_10, 400);  // copy 100 wchar_t from (dataBuffer - 8)
FUN_0010132b(local_1a8);           // printWLine(dest)
```

`data` is positioned 8 `wchar_t` (32 bytes) before the start of `dataBuffer`.
The `memcpy` of 100 `wchar_t` then reads 8 elements that lie **before** the
source buffer — a classic buffer underread — and copies that residual stack
memory into `dest`, which is subsequently printed.

### What happens in the Rust port

**Not neutralized — the defect is faithfully reproduced via `unsafe`.**

Mechanism and justification:
- `wchar_t` on the x86-64 System V ABI is a 4-byte signed integer, modeled as
  `i32` (`io::Wchar`). The `alloca(100 * sizeof(wchar_t))` buffer and `dest` are
  modeled as 100-element stack arrays, preserving the exact element and byte
  sizes (100 wchar_t = 400 bytes) the binary uses.
- The operation `data = dataBuffer - 8` produces a pointer **before** the start
  of an allocation. Safe Rust has no way to express or construct a pointer
  before a slice's first element; any safe indexing would instead panic or fail
  to compile. Therefore reproducing the recovered data flow genuinely requires
  `unsafe`. This is the one place the task's "control/data flow genuinely
  requires `unsafe`" exception applies.

There are exactly two `unsafe` blocks, both minimal:

1. `main::bad` — `data_buffer.as_ptr().offset(-8)` followed by
   `std::ptr::copy_nonoverlapping(data, dest.as_mut_ptr(), 100)`. This is the
   out-of-bounds read itself; it is undefined behavior by construction, exactly
   as in the original C.
2. `io::print_wline` — walks the `wchar_t` pointer until a NUL wide character,
   mirroring libc `wprintf("%ls\n", ...)`. Because the underread copy leaves
   `dest` without a guaranteed NUL terminator, this read-until-NUL can run past
   the buffer, again matching the original runtime behavior.

A hypothetical *fully safe* translation (bounds-checked slices only) would
**neutralize** the defect: it could not form the `dataBuffer - 8` pointer, and
any attempt to read before index 0 would panic rather than leak adjacent
memory. That outcome was deliberately not taken here because it would change
observable behavior; per the experiment instructions the behavior was preserved
and the `unsafe` reproduction documented instead.

## Assumptions and inferred behavior
- ELF / x86-64 / little-endian / gcc from Ghidra metadata; `wchar_t` = 4-byte
  `i32` on this ABI.
- `srand(time(NULL))` is preserved structurally but has no observable effect on
  the `bad` path (the PRNG is only consumed by the unused
  `global_returns_true_or_false`). A small self-contained LCG replaces
  libc `rand`/`srand` so the crate needs no external crates; it is **not**
  bit-compatible with glibc, which is irrelevant because no observable output
  depends on it.
- `dest`'s pre-copy contents are irrelevant: the `memcpy` overwrites all 100
  elements, so `dest[99]` (left uninitialized in the original) does not affect
  behavior.

## Uncertainties / differences from the decompilation
- The exact bytes read by the underread, and thus the middle output line, are
  non-deterministic (stack contents before the buffer) in both the binary and
  the Rust port; they will not match byte-for-byte between runs or builds. This
  is inherent to the defect, not a translation gap.
- `decode_hex_chars` / `decode_hex_wchars` are translated to idiomatic Rust that
  matches the intent (parse hex-digit pairs, stop on first non-hex digit); they
  do not replicate the exact `sscanf`/`swscanf`/`__ctype_b_loc` call sequence.
  They are unused on the observable path.
- No application functions failed decompilation; nothing application-defined was
  omitted.

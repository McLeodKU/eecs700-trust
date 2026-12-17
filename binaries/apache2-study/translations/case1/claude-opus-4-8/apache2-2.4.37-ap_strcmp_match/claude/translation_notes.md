# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.37, amd64)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x00139e40` (image base `0x00100000`; dynamic-symbol
  offset `0x39e40`, matching the locator). Identified from the dynamic symbol table,
  which Ghidra applied on import (2028 of 3338 functions carry recovered names).
- **Closure: just the target itself.** The decompiled body references no globals,
  no composite types, and calls no application-defined helper. Its only callee is
  **itself** (direct recursion). Nothing else needed to be translated. There are no
  stubs standing in for real functions; the only non-original code is the demo
  `main`/test harness, clearly marked.

## What the function does
A wildcard matcher comparing a subject string (`param_1`) to a pattern (`param_2`):
`*` matches any run of characters (incl. empty), `?` matches exactly one character.
As consumed by callers via `(int)`, the result is:
`0` = match, `1` = no match but subject is extensible, `-1` = no match / subject
exhausted.

## Translation approach
Transliteration-free, control-flow-faithful port.
- The C function walks two raw `char *` with pointer arithmetic over NUL-terminated
  strings. Each string is modeled as a `&[u8]` slice that **includes its terminating
  NUL byte**, and pointer arithmetic is replaced by **index arithmetic**. The
  algorithm is entirely offset-relative, so the two recursive self-calls
  (`ap_strcmp_match(pcVar3, pcVar6)`) become tail sub-slices `&param_1[m..]` /
  `&param_2[k..]` — behaviourally identical to passing advanced pointers.
- The `goto LAB_00139eb0` target (reached from two sites with a live `lVar7`) is
  factored into a helper `star_match(param_1, param_2, l_var7)` that recurses back
  into `ap_strcmp_match`. This preserves the exact branch structure without a goto.
- The `do { … } while` at the tail of the else-branch is reproduced with a `loop`
  whose continuation test is evaluated at the bottom (post-test), matching the binary.

## How key quantities were recovered
- **Integer widths / signedness:** Ghidra typed the return `ulong` and emitted the
  literal `0xffffffff`, but the value is always used through a 32-bit `int`
  comparison (`(int)uVar5 != 1`) and the published APR prototype is `int`. The port
  returns **`i32`**; `0xffffffff` is the 32-bit `-1`. Return domain is exactly
  `{-1, 0, 1}`. Indices (`lVar4`, `lVar7`) are offsets into the strings and are
  modeled as `usize`; `lVar7 = (long)(int)lVar4` is a width round-trip that is a
  no-op for the small in-bounds offsets involved.
- **Buffer sizes / loop bounds:** there are no fixed-size buffers. All loops are
  bounded by the NUL terminators of the two input strings; this is preserved exactly
  (every terminating comparison against `'\0'` is reproduced).
- **Char comparisons** use `u8` byte literals (`b'*'`, `b'?'`, `b'\0'`), matching the
  `char` reads in the binary.

## Memory-safety: the unsafe operation and its fate in Rust
The original performs **unbounded pointer reads on caller-supplied strings** with no
length argument (`*param_1`, `param_2[lVar4]`, `param_1 + lVar7`, `pcVar6 + 1`, …).
Correctness depends entirely on both arguments being NUL-terminated; a
non-terminated / adversarial buffer would make the matcher read **past the end of the
buffer** (an out-of-bounds read — the memory-safety defect class for this function).

In the Rust port this is **neutralized naturally, with no `unsafe`**:
- For well-formed (NUL-terminated) inputs every index stays in bounds and behaviour
  is identical — all terminating paths test the byte against `0` before advancing, so
  the translation never needs to read beyond the NUL that is present.
- For a malformed, non-terminated input the equivalent read is a slice index
  (`param_2[k]`, `param_1[m]`, `param_1[0]`), so Rust's **bounds check panics**
  (safe, deterministic abort) instead of performing an out-of-bounds memory read.

Mechanism: **bounds-checked indexing**. No logic was changed to achieve this; it is a
direct consequence of choosing safe `&[u8]` indexing over raw-pointer dereferences.

## `unsafe` blocks
**None.** The data/control flow does not require raw pointers; index arithmetic over
slices expresses it exactly, so reproducing the defect via `unsafe` was unnecessary
and was deliberately avoided per the task constraints.

## Assumptions, differences, uncertainties
- **Assumption:** callers pass NUL-terminated byte slices (the C contract). The demo
  `main` and tests append `\0` to build such slices.
- **Difference from Ghidra output:** `ulong`→`i32` return (justified above); pointers
  →slice indices; `goto`→helper function + bottom-tested `loop`. These are structural,
  not behavioural.
- **Verified behaviour** (demo + unit tests): exact match `0`; `?`/`*` matches `0`;
  bare `*` matches anything `0`; interior/length-mismatch with subject remaining `1`;
  subject exhausted before an exact pattern char `-1`. These agree with the decompiled
  control flow.
- No part of the target is omitted; the port is complete for the target and its
  (empty) application-defined closure.

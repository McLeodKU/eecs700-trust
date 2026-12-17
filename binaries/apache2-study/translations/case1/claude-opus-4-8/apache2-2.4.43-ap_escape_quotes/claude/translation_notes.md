# Translation notes — `ap_escape_quotes` (apache2 2.4.43, BugSpray Q2 Case 1)

## Target and closure
- **Target:** `ap_escape_quotes` @ Ghidra `0x0013c740` (dynamic-symbol name; file
  offset `0x3c740`). Recovered prototype
  `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`. Ghidra reported a
  `void` return, but the function returns the freshly allocated buffer in RAX; the
  port returns the owned buffer.
- **Closure (1 function):** `apr_palloc` @ `0x00135870`, a PLT **thunk** to the
  **EXTERNAL** APR library allocator. The decompiler cannot marshal the EXTERNAL
  target (`Cannot marshal address space: EXTERNAL`); only the thunk body is
  available. APR is a well-known library, so `apr_palloc` is modeled with a Rust
  equivalent rather than translated — see stubs.
- No other application-defined callees, structs, or globals are touched. The
  function reads only its two arguments and writes only the buffer it allocates,
  so the closure is genuinely minimal.

## Translation approach
Translated from the Ghidra C-like output in `../ghidra/decompiled.c` (not from any
external source). The function is a classic two-pass string escaper:
1. **Length pass** computes the escaped output length.
2. **Copy pass** allocates `newlen + 1` bytes via `apr_palloc` and fills them.

The decompiled copy pass uses `goto`s to *fold* a quote that follows an escaped
pair into the current iteration. I verified by hand-tracing (`"`, `\"`, `\X"`,
`\\`, trailing `\`, `a\b`) that this folding is behaviourally identical to
processing exactly one unit per iteration — an escaped pair (`\` + next byte), a
bare `"` (emitted as `\"`), or a plain byte. The Rust port therefore uses a clean
one-unit-per-iteration loop that produces byte-for-byte identical output, rather
than transliterating the gotos.

### Observable behaviour preserved
- backslash + non-NUL byte → copied verbatim as a 2-byte pair (escaped byte is
  **not** re-escaped);
- bare `"` → `\"` (2 bytes);
- trailing backslash (followed by NUL) → copied as a single byte;
- any other byte → copied unchanged;
- output is NUL-terminated; allocation is exactly `newlen + 1` (empty input → 1).

### Recovered quantities
- **Integer widths/signedness:** the length counters `iVar4`/`iVar8` are 32-bit
  signed `int`; the allocation size `lVar7` is `(long)(iVar8 + 1)` (sign-extended
  to 64-bit). These widths are preserved: `alloc_len` is `i32`, converted to
  `usize` for the allocation.
- **Buffer size:** exactly `newlen + 1` bytes, as emitted by the decompiled
  `apr_palloc(param_1, lVar7)` call. No fixed-size stack buffers are involved;
  the single buffer is heap/pool-allocated with a computed size.
- **Loop bounds:** both passes are driven by the input NUL terminator; look-ahead
  reads (`param_2[1]`, `param_2[2]`) are only taken when guarded by a preceding
  non-NUL check, so they never read past the terminator. Modeled with
  `s.get(i).unwrap_or(0)`, i.e. end-of-slice reads as NUL.

## Stubs
- `AprPool` — zero-sized stand-in for the opaque `apr_pool_t`. The function makes
  one allocation and never frees, so no pool bookkeeping is reproduced.
- `apr_palloc(&AprPool, size) -> Vec<u8>` — returns a zero-initialized buffer of
  `size` bytes. The real `apr_palloc` returns an un-zeroed raw pointer into
  pool-managed memory; zeroing is behaviourally invisible here because every byte
  read back (through the terminating NUL) is written by the copy pass first.

## Memory-safety defect and its fate in Rust
The memory-unsafe operation in the original is **not** a logic mismatch between the
two passes (they agree for all in-range inputs, verified by tracing). It is a
**latent integer overflow** in the 32-bit `int` length counter: for an input whose
escaped length exceeds `INT_MAX`, the C length pass wraps to a small or negative
value, `apr_palloc` under-allocates, and the copy pass then writes past the end of
the pool buffer — a heap buffer overflow. The widths recovered from Ghidra (`int`
counters, `(long)` sign-extension into the size argument) are exactly the
ingredients of that overflow, which is why the `i32` width is preserved rather than
silently widened to `usize`.

**In the Rust port the defect is NEUTRALIZED** (converted to a safe failure, no
memory corruption) by two independent guards:
1. If the `i32` length wraps to a negative value, `usize::try_from(alloc_len)`
   fails and the allocation is **refused** (panic) instead of under-allocating.
2. The copy pass writes into the fixed-size `Vec<u8>` by index; any write beyond
   the allocated length is caught by Rust's **bounds check** and panics instead of
   corrupting adjacent memory.

Either way the out-of-bounds *write* that exists in the C binary cannot occur in
the Rust port: it becomes a controlled panic. No `unsafe` is used anywhere in the
port, so there is no path back to the original memory-unsafety.

## `unsafe` blocks
None. The entire translation is safe Rust.

## Assumptions, uncertainties, differences from Ghidra
- Return type: Ghidra shows `void`; the binary returns the buffer pointer. The port
  returns the owned buffer (`Vec<u8>`). This is a representational difference, not a
  behavioural one.
- The input is modeled as `&[u8]` without the trailing NUL; end-of-slice is treated
  as the C NUL terminator.
- The `goto`-based folding in the decompiled copy pass is reorganized into a clean
  loop; output is byte-identical (verified by the included unit tests and by manual
  tracing), but the control-flow shape differs from the literal decompilation.
- The output buffer is an owned `Vec<u8>` rather than a pointer into a shared pool;
  this does not affect the bytes produced.

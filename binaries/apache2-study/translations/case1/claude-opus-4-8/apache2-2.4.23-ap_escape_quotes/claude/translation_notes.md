# Translation notes — `ap_escape_quotes` (apache2 2.4.23)

## Target and closure
- **Target:** `ap_escape_quotes` @ `0x00138430` (file offset `0x38430`, image base
  `0x00100000`). Located via the exported dynamic symbol; the exported name was
  already applied by Ghidra's ELF loader.
- **Closure (1 function):** `apr_palloc` — the only callee. It is an **EXTERNAL**
  import (libapr-1) with no body in this binary, so Ghidra cannot decompile it
  (`Cannot marshal address space: EXTERNAL`). It is a well-known APR pool
  allocator and is **modeled** in Rust (see stub below), not translated.
- No other application-defined callees, structs, or globals are referenced. The
  only types used are `apr_pool_t *` (opaque pool handle) and `char *`.

## Recovered signature
Ghidra recovered `void ap_escape_quotes(undefined8 param_1, char *param_2)`.
The decompiler dropped the return value; the APR-declared prototype is
`char *ap_escape_quotes(apr_pool_t *p, const char *instring)` and the function
returns the allocated output buffer. The port returns the buffer (`Vec<u8>`),
matching the real API. This is the only material difference from the raw
decompilation.

## Translation approach
Idiomatic safe Rust, two passes mirroring the decompilation exactly:

1. **Size pass.** Walk `instring` computing `newlen`: `+1` per ordinary byte,
   `+2` per `"`, `+2` per `\x` escape pair (consuming both bytes), and a lone
   trailing `\` contributes `+1` (the size loop `break`s on it). Allocate
   `newlen + 1` bytes. Empty input allocates `1` byte.
2. **Copy pass.** Copy input to output, emitting a leading `\` before each
   unescaped `"` and copying `\x` pairs verbatim; a `"` found immediately after
   a copied pair is itself backslash-prefixed. Terminate with `\0`.

Control flow (including the `do/while` size loop, the mid-loop `break` on a
trailing backslash, and the `goto`-based quote handling in the copy loop) was
reproduced by behavior, not transliterated: indices into slices replace the raw
pointer walks, and the two `LAB_*` join points become ordinary branches. The
harness inputs confirm the expected escaping (e.g. `say "hi"` -> `say \"hi\"`).

### Recovered quantities
- **Integer widths/signedness:** the two counters (`iVar2`/`iVar6`) are C `int`;
  kept as `i32`. The allocation length (`lVar7`) is C `long`; computed as
  `(i6 as i64 + 1) as usize`, matching `lVar7 = (long)(iVar6 + 1)`.
- **Buffer size:** exactly `newlen + 1` bytes (`1` for the empty string),
  identical to the binary's `apr_palloc(p, lVar7)`.
- **Loop bounds / NUL handling:** `instring` is modeled as a NUL-terminated
  `&[u8]`. The decompiled code reads `instring[i+1]`/`instring[i+2]` only behind
  guards that keep those indices at or before the NUL, so every read stays in
  bounds for a NUL-terminated slice.

## Stubs
- **`apr_palloc`** -> `fn apr_palloc(_pool, size) -> Vec<u8>` returning a
  zero-initialized `size`-byte buffer. The pool arena/lifetime is not modeled
  (irrelevant to byte-level behavior). Zero-init vs APR's uninitialized memory is
  benign: the function always writes its own terminating NUL and never reads a
  byte it has not written within the region.
- **`AprPool`** -> empty struct standing in for `apr_pool_t *`.

## `unsafe`
None. No `unsafe` block was needed; the recovered behavior is fully expressible
in safe Rust.

## Memory-safety analysis (research question Q2)
The memory-unsafe operations in the binary are the raw pointer stores in the
copy pass (`*pcVar4 = ...`, `pcVar4[1] = ...`, `*pcVar3 = '\0'`) into the fixed
`apr_palloc(p, newlen+1)` region, performed with **no bounds enforcement**. This
function is historically associated with a heap-buffer-overflow defect class:
if the size pass ever under-counts relative to what the copy pass writes, the C
code writes past the allocation and corrupts the heap silently.

In this port the allocation is a **fixed-length `Vec<u8>` of exactly `newlen+1`
bytes** (not a growable push target), and every write is a **bounds-checked
indexed store**. Consequently any size miscalculation cannot produce an
out-of-bounds write: it is converted into a **deterministic panic** at the
offending index.

**Is the defect neutralized? yes** — bounds-checked `Vec<u8>` indexing turns any
underallocation (the overflow-class defect) into a safe panic instead of a
silent heap overflow; no `unsafe` is used, so Rust's checks are not bypassed.
(For the inputs exercised, the size and copy passes agree exactly, so no panic
occurs; the neutralization is structural — it holds for any input that would
have overflowed in C.)

## Assumptions, uncertainties, differences
- Input must be NUL-terminated (C `const char *` contract); enforced by the
  caller/harness via a trailing `0` byte.
- Return value re-added relative to Ghidra's `void` prototype (see above).
- Observable behavior preserved: for a given input, the returned string bytes
  and the allocated buffer length match the binary's two-pass computation.
- Debian dbgsym was **not** loaded into Ghidra (the MCP import exposes no
  external-DWARF/attach option); it was unnecessary because the target is named
  by its exported dynamic symbol.

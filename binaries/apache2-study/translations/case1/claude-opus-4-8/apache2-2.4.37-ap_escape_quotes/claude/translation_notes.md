# Translation notes — `ap_escape_quotes` (Apache httpd 2.4.37, amd64)

BugSpray Q2, Case 1. Source of truth: the `apache2` binary and its GhidraMCP
decompilation (`../ghidra/decompiled.c`). No source, CVE, advisory, or
changelog was consulted.

## Target and closure

- **Target:** `ap_escape_quotes` @ `0013c5b0` (image base `0x100000`; file
  offset `0x3c5b0`, matching the locator). Recovered C prototype (APR
  convention): `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.
  Ghidra typed it `void ... (undefined8 param_1, char *param_2)` because the
  returned pointer is the allocation and the `char *` return is not recovered;
  `param_1` is the pool, `param_2` the input string.
- **Closure:** exactly one callee, `apr_palloc` @ `00135850`, which is an
  **EXTERNAL** imported symbol (libapr-1.so) — no body exists in this binary
  (decompilation reports "Cannot marshal address space: EXTERNAL"). It is a
  well-known APR pool allocator, so it is **modeled** (see `Pool::palloc`),
  not translated. No application-defined callees, no globals, and no custom
  structs are referenced; the only types touched are the opaque pool pointer
  and `char *` C strings.

## Translation approach

The function has two sequential passes:

1. **Size pass** (`escaped_size`): walks `instring` and computes the output
   buffer length `lVar7` (including the trailing NUL).
2. **Copy pass** (`escape_copy`): allocates `lVar7` bytes via `apr_palloc`
   and copies, prefixing each `"` with `\`.

Both passes were translated directly from the decompiler output, preserving
control flow, the per-character classification, and pointer advances. The two
`goto` labels in the copy pass are reproduced faithfully: `LAB_0013c635`
("emit a `\` then the pending char") via the `jump_635` flag, and
`LAB_0013c63f` ("terminate on NUL, else fall to the common tail") inline.

- **Input representation:** `instring` is passed as the C-string bytes
  *including* the terminating NUL (`&[u8]`), so pointer reads `param_2[1]`
  and `param_2[2]` become in-bounds slice indexes. These reads are provably
  within the NUL-terminated buffer in the original (each is guarded by a
  preceding non-NUL check), so no logic change is needed.
- **Output representation:** `Pool::palloc(size)` returns a `vec![0u8; size]`;
  the copy pass writes through `out[o]`. Returning the buffer is the
  observable equivalent of returning the pool `char *`.

### How key quantities were recovered

- **Buffer size:** read directly from the size pass (`lVar7`): empty string →
  1; otherwise `iVar8 + 1`, where `"` contributes 2, a `\x` pair contributes
  2, every other byte contributes 1, and a trailing lone `\` contributes 1.
- **Integer widths/signedness:** `iVar3`/`iVar8` are 32-bit signed `int`
  (modeled as `i32`), widened to 64-bit (`(long)(iVar8 + 1)`) before the
  allocation — reproduced as `(last as i64 + 1) as usize`.
- **Loop bounds:** the do/while (`while (cVar5 != '\0')`) and the early
  `break` on a trailing lone backslash are mirrored exactly so the size pass
  and copy pass stay bit-for-bit equivalent to the binary.

## The memory-safety defect and what happens to it in Rust

**Original defect (heap buffer overflow / out-of-bounds write).** The two
passes classify the byte that *follows* a `\x` escape pair differently:

- The **size pass**, after consuming `\` + `instring[1]` (advance 2), makes
  `instring[2]` the current char and re-classifies it on the next iteration
  (so a `\` there starts a *new* escape pair, consuming two more bytes).
- The **copy pass**, after writing `\` + `instring[1]`, emits `instring[2]`
  as a **single literal byte** in the common tail (unless it is `"`), then
  advances. It does *not* treat `instring[2]` as the start of a new pair.

For inputs where an escape pair is followed by another `\...` sequence, the
passes desynchronize and the copy pass emits more bytes than were allocated.

**Concrete failing input:** `\a\"` (bytes `5C 61 5C 22 00`).
- Size pass computes `5` (`\a`→2, then `\"`→2, +1 NUL).
- Copy pass emits `\ a \ \ "` and a terminator = writes indexes `0..=5`
  (6 bytes) into a 5-byte buffer → a one-byte heap overflow in the original C
  (`size_pass_undercounts_desync_input` and the walk-through verify this).

**Outcome in the Rust port: NEUTRALIZED.** The output is a length-`size`
`Vec<u8>` written by index, so the desynchronized write `out[5]` on a 5-byte
buffer triggers Rust's bounds check and **panics** ("index out of bounds")
instead of corrupting adjacent heap memory. The defect class (OOB write) is
converted into a controlled, safe panic. This is demonstrated by the
`#[should_panic]` test `desync_overflow_is_caught`. Observable behavior is
otherwise preserved: for every well-formed input where the two passes agree
(all normal strings), the port produces byte-identical output (checked
against an independent oracle in the tests).

Trade-off recorded honestly: safe Rust removes the *memory-corruption*
consequence but, translated faithfully, still reaches an invalid state on the
pathological input — surfacing as a panic (availability) rather than silent
corruption. A behavior-preserving faithful port cannot both keep the buggy
size arithmetic and avoid the invalid write; Rust's bounds check is what
changes the *consequence*.

## `unsafe`

None. The entire port is safe Rust; no `unsafe` block was needed. The
original's raw pointer writes are expressible as safe indexed slice writes,
which is precisely what provides the neutralization.

## Stubs / models

- `apr_palloc` → `Pool::palloc`: returns a zeroed buffer of exactly the
  requested size. Real APR returns uninitialized pool-owned memory; the only
  behavior this slice depends on is "a writable region of exactly `size`
  bytes," which is preserved. The caller owning the `Vec` rather than the
  pool owning it is not observable for a single allocation.

## Assumptions, uncertainties, differences from the decompilation

- The `char *` return type was inferred (Ghidra lost it); all callers use the
  returned buffer, consistent with `ap_escape_quotes` returning the allocation.
- The decompiler's `goto`/label structure was preserved semantically, not
  textually; the restructured `jump_635` flag is exactly equivalent (verified
  by trace and by the equivalence tests).
- `instring` is assumed NUL-terminated (a C-string contract); the port indexes
  the slice accordingly.
- No functional differences from the decompilation were introduced; the only
  intentional divergence is the representation change (sized `Vec` + indexed
  writes) that yields the bounds check.

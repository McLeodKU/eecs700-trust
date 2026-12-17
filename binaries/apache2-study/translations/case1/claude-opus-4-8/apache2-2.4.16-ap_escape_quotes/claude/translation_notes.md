# Translation notes — `ap_escape_quotes` (apache2 2.4.16)

## Scope / closure
- **Target:** `ap_escape_quotes` @ `0013bef0` (exported symbol; dynamic symbol
  table gave the name, so it was identified without DWARF).
- **Closure included:** only `apr_palloc` (APR pool allocator). In this binary
  `apr_palloc` is an **external imported stub** (`EXTERNAL:0000012c`, from
  libapr-1) with no body, so there is nothing to decompile or translate; it is
  modeled by a Rust stub (`AprPool::palloc`) that returns a writable buffer of
  the requested size — the only property the target depends on. No other
  application-defined functions, structs, or globals are referenced.

## Translation approach
- The function is a classic two-pass string escaper: pass 1 counts the output
  length, `apr_palloc` allocates `newlen + 1` bytes, pass 2 copies while
  inserting a `\` before every unescaped `"`. A backslash followed by a non-NUL
  character escapes that character and both are copied verbatim (so the escaped
  char is never itself re-escaped); a trailing backslash is copied as one byte.
- The port mirrors control flow and both passes. The original `const char *`
  is modeled as a `&CStr`; `to_bytes_with_nul()` gives a byte slice ending in
  `0`, so the look-ahead `s[j + 1]` is always in bounds and `j` never runs past
  the NUL — matching the pointer semantics of the binary.
- Pointer walks become index walks; the apr_palloc buffer becomes a `Vec<u8>`
  of the **same byte count** (`newlen + 1`).

## How key quantities were recovered
- **Buffer size:** from the sizing loop — `+1` per char, an extra `+1` per
  unescaped `"`, an extra `+1` per `\<non-NUL>` pair (consuming the next char),
  then `+1` for the terminator. Empty input yields length 1 (`lVar7 = 1` branch
  / `newlen + 1 == 1`).
- **Integer width/signedness:** the counter is C `int` (Ghidra `iVar2`/`iVar6`,
  32-bit signed) — kept as `i32` (`newlen`). The index/length cast to `usize`
  matches the `(long)` widening before `apr_palloc`.
- **Character classes:** `'"'` (0x22) and `'\\'` (0x5C), read directly from the
  decompilation.

## Difference from Ghidra's decompilation
- Ghidra's **copy** loop had merged one iteration of the next loop pass into the
  backslash branch (the `goto LAB_0013bf69 / LAB_0013bf76` structure), a
  compiler optimization. It is unrolled back into the plain two-pass form, which
  is behaviorally identical. All demonstrated inputs round-trip as expected and
  a test asserts the allocation length equals the bytes written.

## Memory-safety analysis
- **Unsafe operation in the original:** every write is a raw, unchecked pointer
  store (`*pcVar4 = ...`, `pcVar4[1] = ...`) into an `apr_palloc` buffer whose
  size was decided by a *separate* counting pass. There is no bounds check: if
  the counting pass and the copy pass ever disagree, the copy overruns the
  heap allocation. This is the memory-unsafe pattern the Q2 question targets.
- **What happens in Rust:** all writes go through bounds-checked slice indexing
  (`out[oi] = ...`). Reading `s[j + 1]` is likewise checked. If the two passes
  disagreed for any input, the copy pass would **panic** (index out of bounds)
  instead of silently corrupting adjacent heap memory. The defect class
  (out-of-bounds heap write) is therefore **neutralized**: converted from
  undefined behavior / memory corruption into a safe, deterministic panic.
- **No `unsafe` blocks** were used; the recovered behavior is fully expressible
  in safe Rust, so none was needed.
- **Observed on this build:** in the recovered logic the sizing and copy passes
  are consistent for every input exercised (bare/escaped quotes, trailing
  backslash, mixes, empty), so no overflow was actually triggered — the port
  reproduces output byte-for-byte. The neutralization is of the *mechanism*
  (unchecked pointer writes → bounds-checked writes), not the patching of a
  demonstrated overflow in this particular function.

## Stubs
- `AprPool` / `AprPool::palloc` — stand-in for `apr_pool_t` / `apr_palloc`.
  Returns a zeroed `Vec<u8>` of the requested size (real apr_palloc does not
  zero, but the caller overwrites every byte through the terminator, so this is
  unobservable). Marked clearly in the source.

## Assumptions / uncertainties
- Input is a valid NUL-terminated C string (the function's contract).
- A pathological input long enough to overflow `i32 newlen` would, in the C
  original, invoke integer-overflow UB; in Rust the debug build panics on the
  `+=` overflow and the `as usize` cast of a huge/negative value would drive an
  oversized allocation that aborts — another safe failure rather than silent
  corruption. Not exercised by the harness.

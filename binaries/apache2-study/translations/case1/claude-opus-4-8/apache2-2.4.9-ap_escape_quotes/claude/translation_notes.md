# Translation notes — `ap_escape_quotes` (Apache httpd 2.4.9, BugSpray Q2 Case 1)

## Target & closure
- **Target:** `ap_escape_quotes` @ `0x0013b9a0` (199 bytes), exported dynamic
  symbol in `/usr/sbin/apache2`. Decompiled with GhidraMCP (Ghidra 12.1.3).
- **Closure (1 callee):** `apr_palloc` — an **EXTERNAL** symbol imported from
  `libapr-1.so.0` (PLT thunk @ `0x00133fe0`, external loc `EXTERNAL:0000012c`).
  It has no body in this binary (Ghidra decompile failed: *"Cannot marshal
  address space: EXTERNAL"*), so it is a **stub** modeling the well-known APR
  pool allocator. No other application-defined functions, structs, or globals
  are touched — the function reads only its two parameters and string literals
  (the characters `"` `\`), so the closure is minimal.

## Approach
Translated from Ghidra's C-like output plus the disassembly, as idiomatic Rust
(not a transliteration of the decompiler's `goto`). The original is a classic
**two-pass string escaper**: pass 1 walks the input computing the output length;
pass 2 allocates that many bytes and copies while escaping. Both passes are
reproduced with the same branch structure and the same integer types.

### Recovered signature
Ghidra reports `void ap_escape_quotes(undefined8 param_1, char *param_2)`, but
the disassembly shows `RAX` (the `apr_palloc` return, i.e. the buffer start) is
never clobbered across the copy loop and is live at `RET`. The function
therefore returns `char *` (the escaped buffer). The Rust port returns the owned
`Vec<u8>` buffer, modeling that returned pointer. Params:
`param_1` = `apr_pool_t *p`, `param_2` = `const char *instring`.

### Escaping semantics (recovered, not from source)
- `"` → `\"` (insert a backslash before each double quote).
- `\X` (backslash + any non-NUL `X`) → copied through verbatim as `\` then `X`;
  the byte *after* `X` is then processed in the same iteration (quote-escaped if
  it is `"`). This matches both the size loop (`\`+next counts as 2, consumes 2)
  and the copy loop (`goto LAB_0013ba10`).
- A **trailing** `\` (final byte) → copied literally as one `\`.

### How key quantities were recovered
- **Integer widths/signedness:** `iVar3`/`iVar6` (loop counters) and the result
  `newlen` are 32-bit **signed** `int` in the binary; kept as `i32`. The length
  is sign-extended to 64-bit before the call (`MOVSXD RSI, ESI`); modeled by
  passing `newlen as i64` to the `apr_palloc` stub.
- **Buffer size:** exactly `newlen` bytes, where `newlen = tentative + 1`
  (output chars + 1 NUL), or `1` for empty input — taken directly from the
  `lVar7` computation. The Rust buffer is `newlen` bytes, same as the binary.
- **Pointer reads** `param_2[1]`/`param_2[2]` are modeled as `instring[p+1]` /
  `instring[p+2]` into a NUL-terminated slice; the control flow guarantees these
  indices stay within the terminating NUL.

## Memory-safety defect — what happens in the Rust port
The unsafe operation in the original is the set of **unbounded pointer writes**
(`*pcVar2`, `pcVar2[1]`, `*pcVar4`) into the single heap buffer whose length was
computed by a *separate* first pass. If the two passes ever disagree on the
required length — or if the 32-bit signed `newlen` overflows/goes negative on a
≥2 GiB input and is then sign-extended into a bogus `apr_size_t` — pass 2 writes
past the allocation, a classic **heap buffer overflow**.

In the Rust port this defect is **neutralized (converted to a safe panic), not
reproduced**:
- Every output write is a **bounds-checked** index into a `Vec<u8>` of exactly
  `newlen` bytes. Any size/copy mismatch triggers an index-out-of-bounds
  **panic** (a controlled abort) instead of corrupting the heap.
- The length conversion in the `apr_palloc` stub uses `usize::try_from(i64)`,
  which **rejects a negative/oversized length** rather than performing a wild
  allocation, closing the integer-overflow path as well.
- No behavior was intentionally changed to "fix" the bug: the logic, branch
  structure, counts and buffer size are faithful; safe-Rust semantics do the
  neutralizing on their own, as the task allows.

**Verdict: neutralized.** Bounds-checked indexing turns any would-be overflow
into a panic.

## `unsafe`
**None.** The whole slice is expressible in safe Rust; no `unsafe` block was
needed or used.

## Stubs
- `apr_palloc` → `AprPool` + `fn apr_palloc(&mut AprPool, i64) -> Vec<u8>`
  (zero-initialized owned buffer). Zeroing is a benign superset of APR's
  "uninitialized" contract here, since the function writes every byte it reads.

## Assumptions / differences from Ghidra output
- Input is a valid NUL-terminated C string (the slice includes the NUL), as the
  original assumes.
- Ghidra's `void` return is corrected to the real `char *` (justified above via
  the disassembly); this is a signature fix, not a behavior change.
- `main` + `#[cfg(test)]` are a **harness only** (benign inputs), not part of the
  recovered function; they exist so the slice builds and to sanity-check
  behavior.

## Uncertainties
- `apr_palloc`'s real arena semantics (alignment, reuse) are not modeled beyond
  "return N writable bytes"; irrelevant to this function's observable output.
- Behavior on a non-NUL-terminated / ≥2 GiB input is where C would overflow;
  Rust panics instead (see above). Not exercised by the harness.

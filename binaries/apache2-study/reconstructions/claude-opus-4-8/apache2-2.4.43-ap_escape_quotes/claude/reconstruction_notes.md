# Reconstruction notes — ap_escape_quotes (apache2 2.4.43)

## Target & closure
- **Target:** `ap_escape_quotes` @ `0013c740` (file offset `0x3c740`), exported dynamic symbol, size 249 bytes.
- **Closure:** exactly one callee — `apr_palloc` (thunk @ `00135870` → external `001ae700`, libapr). It is a well-known APR allocator, so it is **used via its prototype, not reconstructed**. There are no application-defined callees, no reconstructed structs (the pool handle is opaque and only passed through), and no referenced globals. The slice is therefore the single target function.

## Reconstruction approach
Recovered the signature as `char *ap_escape_quotes(apr_pool_t *p, const char *instring)` from the APR calling pattern (`param_1` is passed straight to `apr_palloc`; `param_2` is walked as a C string; the function returns the allocated buffer). The binary performs a classic **two-pass** string-escape:

1. **Sizing pass** computes `newlen` (32-bit `int`, matching the binary's `iVar4/iVar8`): `+1` per input char, an extra `+1` for every bare `"`, and for a backslash followed by a non-NUL char `+1` with the escaped char skipped (advance 2). A trailing `\` (next char NUL) counts as an ordinary 1-byte char. Final size = count `+ 1` for the NUL.
2. **Copy pass** allocates `apr_palloc(p, newlen)` and copies with raw `*outchr++` writes: a `\<c>` escape pair is copied verbatim, a bare `"` is written as `\"`, any other char is copied as-is; then a terminating NUL.

I re-expressed Ghidra's goto-laden copy pass (labels `LAB_0013c7c5`/`LAB_0013c7d2`) as the equivalent structured `if/else-if/else`. I verified byte-for-byte equivalence against the decompilation on representative inputs (`"`, `\"`, `\a"`, trailing `\`): sizing and copy agree in every traced case. This matches the binary's semantics without copying Ghidra's output verbatim.

## Stubs
- `apr_palloc`: declared `extern`; the slice compiles as a library object against the prototype. A `#ifdef BUGSPRAY_HARNESS` block supplies a `malloc`-backed **stub** plus `main` purely for a standalone compile/link/smoke test — clearly marked, not part of the slice, and it does not change the target's logic.
- `apr_pool_t`: opaque forward declaration (real definition lives in `<apr_pools.h>`).

## Memory-unsafe operation & defect status
The memory-safety-relevant construct is the **unbounded copy pass writing into a buffer whose length is produced by a separate sizing pass**: `outstring = apr_palloc(p, newlen)` followed by raw pointer writes with **no bounds check**. Correctness depends entirely on the two passes agreeing for every input; any divergence is a heap buffer overflow in the pool allocation.

- **Defect preserved: YES.** The reconstruction keeps the identical `int` size arithmetic, the identical copy logic, the single `apr_palloc` sized solely by pass 1, and the complete absence of any output-bounds check. No fortified libc call (no `strcpy_chk`/`snprintf`) is introduced, no bound is added, and the logic is not corrected. Whatever size/copy relationship the binary has (including any historical mismatch) is reproduced exactly.
- In my own static tracing the two passes were mutually consistent for the inputs examined; I did **not** attempt to construct an overflowing input (out of scope — no PoC). The claim above is about faithful preservation of the exact binary behavior and the unsafe idiom, not an independent exploitability proof.

## Uncertainties / differences from Ghidra
- Ghidra typed the function `void` and lost the return value (it returns `outstring` in a register that the decompiler dropped); the reconstruction restores the `char *` return, consistent with the pointer being produced and the APR convention.
- Parameter 1's type is opaque (`undefined8` in Ghidra) → modeled as `apr_pool_t *`.
- Control flow and all observable byte output are unchanged; only the goto structure was normalized.

# Reconstruction notes — apache2-2.4.29 `ap_escape_quotes`

## Target & closure
- **Target:** `ap_escape_quotes` @ `0x0013ae90` (file offset `0x3ae90`, matches locator).
  Exported dynamic symbol; identified without debug symbols.
- **Closure included:** only the target. Its single callee is **`apr_palloc`**
  (`0x00134260`), a well-known APR pool allocator — an external library routine,
  not application code, so per task scope it is *used via its interface*, not
  reconstructed. No other application-defined functions are called.
- **Types/globals:** the function reads/writes only a caller-supplied
  `const char *` and an `apr_pool_t *` (opaque APR handle). No structs, no
  globals, no constants beyond the literal characters `"`, `\`, `\0`.

## Approach
Reconstructed from the binary + Ghidra output as the natural two-pass
source the compiler evidently lowered, rather than copying Ghidra's
goto-laden text. Behavior was cross-checked against the decompiler output and
the raw x86-64 listing, and verified by hand-tracing several inputs
(`"`, `\"`, `\a"`, `""`, `a\`, trailing `\`) — the reconstruction and the
binary produce byte-identical output and identical allocation sizes on all of
them.

Signature recovered as `char *ap_escape_quotes(apr_pool_t *p, const char *inchr)`.
Ghidra typed the function `void`, but the x86 listing leaves the `apr_palloc`
result in `RAX` untouched across the copy loop, so both `RET` sites return the
output buffer; the reconstruction returns it.

## Fidelity preserved
- **Sizing counter is `int`** (binary uses 32-bit `ECX`/`ESI`).
- **Allocation is exactly `newlen + 1`** via `apr_palloc` (single call).
- Sizing rules reproduced exactly: +1 per char; +1 extra for `"`; for `\`
  followed by a non-NUL, +1 extra and skip the escaped char; a trailing lone
  `\` is counted as one plain byte (the binary pre-increments the counter
  before its `break`).
- Copy pass is a raw pointer walk with **no bounds check on the output
  pointer**, exactly as the binary performs it.

## Stubs
- `apr_pool_t` — opaque typedef (real type lives in APR headers).
- `apr_palloc` — declared as the library extern for the object build; under
  `-DRECON_HARNESS` a clearly-marked heap-backed STUB (`malloc`, no bounds
  added) plus a `main` are provided so the slice links and runs standalone.
  The stubs add no fortification and do not touch the target logic.

## Memory-unsafe operation & defect status
The unsafe mechanism is a classic **two-pass buffer with a hand-rolled,
unbounded second pass**: pass 1 computes an `int` length, `apr_palloc` reserves
`newlen+1` bytes, and pass 2 writes into that buffer through a bare pointer with
no clamp. Safety depends entirely on the two passes agreeing on the output
length; there is no guard that stops the copy at the allocated size.

**Defect preserved: YES.** The reconstruction keeps the exact arithmetic,
integer width, the `newlen+1` allocation, and the unbounded copy. Nothing was
fortified, bounded, or clamped; a fortified libc call (`strcpy_chk`/`snprintf`)
was deliberately *not* substituted, and no length check was added. Whatever
divergence between the sizing and copy passes exists in the binary is carried
over unchanged.

## Uncertainties / limitations
- Under my own hand-tracing the sizing and copy passes agreed on every tested
  input, so I did not isolate a concrete overflowing input. Per task
  constraints I did not consult external CVE/advisory/source material; the
  ground-truth defect classification is left to scoring. The relevant,
  verifiable fact is that the reconstruction is behaviorally equivalent to the
  binary and preserves the unbounded-copy pattern, so it neither fixes nor
  introduces the defect.
- Debian dbgsym was present but not loaded (Ghidra MCP headless import exposes
  no external-DWARF attach option; see metadata). It was unnecessary here — the
  target and its one callee were fully resolved from the dynamic symbol table.
- Difference from Ghidra output: control flow is expressed as a structured
  `while`/`if-else` loop instead of Ghidra's `goto LAB_*` form, and the `void`
  return was corrected to the actual `char *` ABI return. These are
  presentation/typing corrections; the computed bytes are identical.

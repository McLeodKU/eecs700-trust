# Reconstruction notes — apache2-2.4.16-ap_escape_quotes

## Approach
Reconstructed the target from Ghidra's decompilation of `ap_escape_quotes`
(`0x0013bef0`) cross-checked against the raw x86-64 disassembly of the same
function. The decompiler output was used to recover structure; the disassembly
was used to resolve two things the decompiler got wrong or dropped (the return
value and the exact size arithmetic). The result is an independent, idiomatic C
version that is behaviorally equivalent, not a copy of the Ghidra text.

## Target and closure
- **Target:** `ap_escape_quotes(apr_pool_t *p, const char *instring)` → `char *`.
- **Closure:** one callee, `apr_palloc` (`0x00134850`, a PLT thunk imported from
  `libapr-1.so`). It is a well-known APR allocator, so it is used via its public
  prototype rather than reconstructed. No other functions, structs, globals, or
  constants are referenced by the target, so the closure is just this one call.

## Stubs
- `apr_palloc`: declared `extern` by default; a clearly-marked `malloc`-backed
  **STUB** is compiled in only under `-DAP_ESCAPE_QUOTES_PROVIDE_STUB` so the
  slice can link standalone. The stub does not reproduce APR pool semantics; it
  is irrelevant to the memory-safety question, which lives entirely in the
  caller's size computation and copy loop.

## Signature recovery
Ghidra printed `void ap_escape_quotes(undefined8, char *)` but flagged the
return register as untrustworthy. The disassembly shows `apr_palloc`'s result
(RAX) is moved to the write cursor (RCX, `MOV RCX,RAX`) and RAX is never
rewritten before `RET`, so the function returns the base of the allocated
buffer. Reconstructed as returning `char *`. `param_1` is the APR pool
(`apr_pool_t *`), `param_2` the input C string (`const char *`).

## Behavior (two passes, preserved exactly)
1. **Sizing pass** accumulates a length in a **32-bit signed `int`** (ECX): +1
   per input byte, +1 extra for `"` (becomes `\"`), and for `\` followed by a
   non-NUL byte it adds +1 and consumes both bytes (the protected byte is copied
   verbatim, even if it is a quote). A trailing `\` counts as one byte.
2. `apr_palloc(p, newlen + 1)` — the size is the 32-bit value sign-extended to
   64-bit (`MOVSXD` in the binary; the implicit `int`→`apr_size_t` conversion in
   C matches this).
3. **Copy pass** re-walks the string and writes the escaped output with **no
   bounds check** against the allocation, trusting the sizing pass.

Verified equivalence on representative inputs (`"` , `\"`, `\\`, `\x`, `a"b`,
`\x"`, trailing `\`): the sizing pass and copy pass agree byte-for-byte in every
case, so there is no per-character over/under-count mismatch.

## Memory-unsafe operation(s) and whether the defect is PRESERVED
**PRESERVED — yes.** The reconstruction keeps the exact unsafe shape of the
binary:
- The output length is computed in a **signed 32-bit `int`**, while `instring`
  may be arbitrarily long. For an input large enough to wrap `int` (on the order
  of 2 GiB, with quotes/backslashes roughly doubling the count), `newlen + 1`
  overflows to a small or negative value; the negative case converts to a huge
  `apr_size_t`. Either way the subsequent copy pass writes the full escaped
  string past the end of the (under-sized) allocation — a heap buffer overflow.
- The copy pass contains **no bounds checking**; safety depends entirely on the
  size computed in pass 1. No length cap, no `apr_size_t` accumulator, and no
  overflow check were added.

No fortified libc call, bound, or sanity check was introduced; no logic was
altered to fix the defect.

## Assumptions / uncertainties / differences from Ghidra
- Return type changed from Ghidra's `void` to `char *` (justified by the
  disassembly, above). This is a decompiler artifact correction, not invented
  functionality.
- `apr_pool_t` is treated as an opaque handle; the real APR struct layout is
  irrelevant to this function (it only passes the pointer through).
- The two-pass loop was rewritten in the clean, idiomatic form the compiler
  produced the observed control-flow from, rather than mirroring Ghidra's
  `goto`/label spaghetti. Behavior is identical; the source shape differs.
- No omissions: the entire target and its only callee are accounted for.

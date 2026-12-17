# Reconstruction notes — apache2-2.4.23 `ap_escape_quotes`

## Target
- `ap_escape_quotes` @ VA `0x00138430` (file offset `0x38430`), amd64.
- Real signature (recovered via ABI + usage): `char *ap_escape_quotes(apr_pool_t *p, char *instring)`.
  Ghidra typed it `void(undefined8, char*)`; see "Return value" below.

## Approach
Reconstructed from the target binary and Ghidra's decompiler output only (no
external source/CVE lookup). The two-pass structure, control flow, data flow,
32-bit `int` length counters, the single `apr_palloc` sizing, and all raw
pointer writes are preserved byte-for-byte in logic. I did **not** simplify
Ghidra's gotos/labels — they are kept so the branch topology (and any defect it
carries) is identical.

## Closure included (and why)
- `apr_palloc` — the function's only callee (direct `CALL 0x131e20`, a PLT thunk
  to the external APR symbol `apr_palloc`). It is a well-known APR allocator, so
  per the task it is used via its header contract
  (`void *apr_palloc(apr_pool_t *, apr_size_t)`), not reconstructed.
- Types touched: `apr_pool_t` (opaque; only passed through to `apr_palloc`) and
  `apr_size_t`. No structs are dereferenced and no globals/constants are read.

No other functions are in the closure.

## Stubs
- Under `-DRECON_HARNESS`: a malloc-backed `apr_palloc` stub plus a `main` that
  exercises the slice. STUB — it only allocates `size` bytes; it is not a
  faithful reconstruction of APR pool allocation. The non-harness library build
  uses the real external `apr_palloc` symbol.

## Return value (notable difference from Ghidra)
In the binary the allocation base returned in RAX is never overwritten by the
copy loop (the loop advances RCX). Ghidra reuses its `pcVar4` as the write
cursor and typed the function `void`, dropping the return. The reconstruction
captures the base in `outstring` and returns it, matching the real ABI.

## Two transcription hazards found and corrected during validation
1. **Return pointer**: initially returned the write cursor (`pcVar4`); corrected
   to the saved base `outstring` (matches RAX). Verified via harness.
2. **Comma operator**: Ghidra's `while (pcVar3 = pcVar4, cVar1 != '\0')` assigns
   `pcVar3` on *every* condition test, including the final exit test. An early
   version moved that assignment into the loop body, which made the terminating
   `*pcVar3='\0'` land one byte early and clobber the last output char
   (`plain`→`plai`). Restored the comma-operator form; output now correct.

## Memory-unsafe operation(s) and defect preservation
The function allocates `newlen+1` bytes in pass 1, then in pass 2 writes into
that buffer through raw, **unbounded** pointer increments (`*pcVar4 = ...`,
`pcVar4[1] = ...`, `*pcVar3 = '\0'`). There is no bounds check against the
allocation during the write, and no NULL check on the `apr_palloc` return.
Correctness depends entirely on the length pass and the copy pass staying in
exact lock-step, and on the `int` (32-bit signed) length accumulator
(`iVar2`/`iVar6`) not overflowing:
- For an input whose escaped length exceeds `INT_MAX`, `iVar6+1` overflows and
  the `(long)` sign-extension yields a bogus `apr_palloc` size → undersized (or
  wildly oversized) allocation → heap write past the buffer.
- Any divergence between the two passes' branch logic produces an
  out-of-bounds heap write with no runtime guard.

**Defect preserved: YES.** The reconstruction keeps the identical two-pass
logic, the same 32-bit `int` counters, the same `apr_palloc(p, len)` sizing, and
the same unchecked raw writes. No bound was added, no fortified/`_chk` libc call
was introduced, and the allocation size expression is unchanged.

## Uncertainties / omissions
- This is scoped verification from the binary alone. Hand-tracing a range of
  short inputs (`"`, `\`, `\"`, `\x"`, `""`, `"\`, ordinary text) showed the two
  passes agree, so I did **not** isolate a *small*-input length/copy mismatch;
  the memory-safety exposure I can substantiate from the binary is the
  structural unchecked-write + signed-`int` sizing pattern described above. If
  ground truth is a specific input-dependent miscount, the faithful replication
  of the exact branch logic preserves it regardless.
- `instring` is declared non-`const` to mirror the binary's reuse of the
  parameter register as a moving cursor without added casts.
- Ghidra's `undefined8` first parameter is reconstructed as `apr_pool_t *`.

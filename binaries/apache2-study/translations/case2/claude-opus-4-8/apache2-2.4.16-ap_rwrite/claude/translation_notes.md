# Translation notes — `ap_rwrite` (Apache httpd 2.4.16), BugSpray Q2 Case 2

## Approach
Function-scoped, direct binary→Rust recompilation. The behavior was recovered
entirely from machine-level views of the binary and written straight to Rust.
**No decompiler was invoked and no intermediate C/pseudocode was produced**,
neither in files nor in reasoning.

## GhidraMCP views used
- `import_file` + `analysis_status` / `get_metadata` (format, arch, counts).
- `find_functions` / `get_functions` (fields: signature, entry_point, body
  bounds only — never `decompiled_code`) to locate the target and name callees.
- `disassemble_function` for `ap_rwrite` (0x143360), `buffer_output`
  (FUN_001419f0), and the brigade-acquire helper (FUN_00141960).
- Disassembly operands supplied the referenced globals (0x39fd60), the data/code
  refs (LEA [0x13fbc0], [0x17b3ed]) and the call targets / PLT thunks.

No decompilation endpoint (`decompile_function`, `force_decompile`, etc.) was
called. `run_script_inline` was not used.

## Target and closure
- **Target:** `ap_rwrite` @ 0x00143360 (exported dynamic symbol; file offset
  0x43360 — matches the locator exactly).
- **Closure (translated):** `buffer_output` (static FUN_001419f0 @ 0x1419f0) —
  the only application-defined function `ap_rwrite` calls directly.
- **Closure (modeled as APR equivalents):** `FUN_00141960` (the brigade
  acquisition helper buffer_output calls) and the APR library routines reached
  from buffer_output: `apr_bucket_transient_create` (0x133d80, PLT thunk),
  `apr_brigade_create` (0x134bd0), and the brigade flush / `ap_pass_brigade`
  path (0x13fb60 / 0x135920 / 0x1357a0, 0x134850, 0x13f950). These are standard
  APR bucket-brigade behavior and are represented by Rust ownership/`Vec`
  equivalents rather than recompiled — the prompt permits modeling well-known
  APR behavior. They are not listed as individually translated functions.

## Signatures and quantities recovered from assembly
System V AMD64 calling convention:
- `int ap_rwrite(const void *buf /*RDI*/, int nbyte /*ESI*/, request_rec *r /*RDX*/)`.
- `apr_status_t buffer_output(request_rec *r /*RDI*/, const char *buf /*RSI*/, apr_size_t len /*RDX*/)`.

Integer widths / signedness:
- `nbyte` is a signed 32-bit `int` (read as ESI; `MOVSXD RDX,ESI` at 0x143372
  **sign-extends** it to the 64-bit `apr_size_t len`). Preserved as `i32` →
  `(nbyte as i64) as u64 as usize`.
- Return value is a 32-bit `int` in EAX: `-1` (0xffffffff) on the two failure
  paths, else `nbyte` (`MOV EAX,EBX`, the full untruncated value).
- `apr_status_t` is a 32-bit int; `APR_SUCCESS == 0` inferred from
  `TEST EAX,EAX / JNZ` after the call and the `XOR EAX,EAX` zero-length return.

Struct offsets (from memory operands, no type recovery needed):
- `request_rec+0x00` pool, `+0x08` connection, `+0x1a8` cached output brigade.
- `conn_rec+0x80` bucket_alloc, `conn_rec+0x9c` `aborted` (read as a dword and
  `TEST`ed — an `unsigned aborted:1` bitfield word).

Control flow (ap_rwrite): abort check → sign-extend → call buffer_output →
status check → return nbyte; two distinct `return -1` tails (0x143390 before
the RBX push, 0x1433a0 after it). buffer_output: `len==0` fast return
APR_SUCCESS (0x1419f5), else acquire brigade, create a transient bucket over
`(buf,len)`, enqueue, and flush/pass the brigade.

No fixed-size stack buffers exist in either function (ap_rwrite only `PUSH RBX`;
buffer_output `SUB RSP,0x8` scratch). The security-relevant quantity is `len`,
not a stack array, so there is no N-byte buffer to mirror.

## Memory-unsafe operation and its fate in Rust
**Defect:** `ap_rwrite` accepts a signed `int nbyte` and sign-extends it into an
unsigned `apr_size_t len` with no `nbyte >= 0` check. A negative `nbyte` becomes
a near-`SIZE_MAX` length that `buffer_output` passes unchanged into
`apr_bucket_transient_create(buf, len, ...)`. The transient bucket trusts that
length; when the bucket is later read/flushed, `len` bytes are consumed from
`buf`, reading far past its real end (out-of-bounds read / heap overflow).
Nothing in either function validates the length.

**In the Rust port:** the sign-extension is reproduced faithfully (so a negative
`nbyte` still produces `usize::MAX`), but the point where the native code would
read `len` bytes from `buf` is expressed as the safe slice `buf[..len]`. Rust's
mandatory slice bounds check turns the oversized length into a deterministic
panic (`range end index 18446744073709551615 out of range for slice of length
5`) instead of an out-of-bounds memory access.

**Verdict: neutralized.** Mechanism: safe-slice bounds check (panic), not an
`unsafe` reproduction. Observable behavior for all in-range inputs is preserved
(returns `nbyte`; `-1` on abort/failure; `0` for zero length; bytes reach the
connection output).

## `unsafe` blocks
None. The entire slice is expressible in safe Rust. (Reproducing the bug would
have required `unsafe` + `slice::from_raw_parts`; per the prompt the safe
semantics were allowed to neutralize it, and this is recorded above.)

## Stubs / models (clearly marked in code)
- `BucketAlloc` — opaque stand-in for `apr_bucket_alloc_t*` (conn_rec+0x80).
- `Brigade` / `acquire_brigade` — model FUN_00141960 + `apr_brigade_create`;
  effect is "r has a cached brigade".
- Brigade flush models the output-filter chain (`ap_pass_brigade`) by appending
  flushed bytes to `conn.out`, giving an observable result and an always-success
  status (the real filters' error status is environment-dependent and out of
  scope for this slice).
- `main`/tests are a harness only, labeled as such.

## Assumptions, uncertainties, omissions
- The exact fast-path vs. slow-path brigade bookkeeping in buffer_output
  (the `CMP RAX,[RBX+0x1a8]` branch and the bucket list-splice at 0x141a42–a63)
  is a transient-bucket enqueue + flush; it is modeled by the single enqueue +
  flush above. The branch selects whether an existing brigade is reused vs. a
  new one created — behaviorally equivalent for a single write.
- Filter-chain return status is assumed APR_SUCCESS in the model; the real value
  depends on downstream filters not present in this scope. This does not affect
  the memory-safety conclusion.
- Debian debug symbols were **not** applied to the analyzed program: GhidraMCP
  exposes no endpoint to attach an external DWARF/.debug file to an already
  imported program, and the decompiler/`run_script_inline` were off-limits.
  The target was nonetheless identified precisely from the exported dynamic
  symbol `ap_rwrite` at file offset 0x43360 (VA 0x143360), exactly matching the
  locator; the direct APR callee was recovered from the PLT/dynsym
  (`apr_bucket_transient_create`). `buffer_output` and the brigade helper remain
  `FUN_` (static, not in dynsym), consistent with symbols coming from the
  dynamic table only.

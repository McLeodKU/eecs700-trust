# Reconstruction notes - apache2-2.4.37-ap_rwrite (BugSpray Q1)

## Approach
Worked only from the stripped binary and Ghidra's decompiler/disassembler
output. Located `ap_rwrite` via the retained dynamic symbol table at
`0x00144430` (base 0x00100000 + file offset 0x44430). Decompiled the target,
then followed its single application-defined callee chain, confirming each
control/data path against the raw disassembly before writing C.

## Target and closure (what was included, and why)
- **`ap_rwrite`** (target): `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
  Returns `-1` if `r->connection->aborted` (conn+0x9c) is set; otherwise calls
  the internal output buffer-er and returns `nbyte` on success, else `-1`.
- **`buffer_output`** (`FUN_00142470`): the real work. Required - it performs
  the length-driven data movement. Signature inferred as
  `apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)`.
  Two paths: (A) if the OLD_WRITE filter is the top output filter, write into
  its brigade via `apr_brigade_write`; (B) otherwise wrap the data in a
  transient bucket, append it to the pass brigade (an inlined
  `APR_BRIGADE_INSERT_TAIL`), `ap_pass_brigade` it down, then `apr_brigade_cleanup`.
- **`find_or_create_old_write_filter`** (`FUN_001423d0`): required because
  `buffer_output` depends on its return value and on the filter ctx it sets up.
  Walks `r->output_filters` for the filter whose `frec == ap_old_write_func`;
  if absent, `apr_palloc`s a 16-byte ctx (zeroed), creates the pass brigade at
  ctx+0x08, and `ap_add_output_filter("OLD_WRITE", ...)`. Returns `r->output_filters`.

These three are the complete application-defined closure.

## Stubs / external dependencies (declared, not reconstructed)
Well-known APR/httpd APIs are used via prototypes only (slice builds with
`gcc -c`, so they stay unresolved; no stub bodies needed):
`apr_palloc`, `apr_brigade_create`, `apr_brigade_write`, `apr_brigade_cleanup`,
`apr_bucket_transient_create`, `ap_add_output_filter`, `ap_pass_brigade`,
`ap_filter_flush`. Globals declared `extern`: `ap_old_write_func`
(`ap_filter_rec_t *`, compared against `f->frec`). String literal `"OLD_WRITE"`
preserved.

## Data structures recreated (offsets verified by _Static_assert vs. binary)
- `request_rec`: pool@0x00, connection@0x08, output_filters@0x1a8.
- `conn_rec`: bucket_alloc@0x80, aborted@0x9c (int).
- `ap_filter_t`: frec@0x00, ctx@0x08, next@0x10.
- `apr_bucket_brigade`: p@0x00, list{next@0x08, prev@0x10}, bucket_alloc@0x18;
  matches the inlined ring insert (sentinel `&bb->list` == bb+0x08).
- `apr_bucket`: link{next@0x00, prev@0x08}.
- `old_write_ctx` (16 bytes): bb_write@0x00 (lazily created in path A),
  bb_pass@0x08 (created at setup, used in path B).

## Memory-unsafe operation and defect status
**Operation:** `ap_rwrite`'s `nbyte` parameter is a **signed 32-bit `int`**.
The binary sign-extends it with `MOVSXD RDX, ESI` into the 64-bit `apr_size_t`
length passed to `buffer_output`, which forwards it unchecked to
`apr_brigade_write` / `apr_bucket_transient_create` (the downstream copy
length). There is **no non-negativity check and no upper bound** on `nbyte`
before it becomes a size. A negative `nbyte` sign-extends to a near-`SIZE_MAX`
length; a length > INT_MAX likewise flows through unvalidated.

**Status: PRESERVED.** The reconstruction keeps `int nbyte` signed, reproduces
the sign-extending widening as `(apr_size_t)(long)nbyte`, and passes it onward
with no added guard. The only guard present in the binary (`len == 0` early-out
in `buffer_output` and the `aborted` check in `ap_rwrite`) is reproduced
exactly; neither bounds the length. No fortified libc call is introduced (the
copy happens inside the APR routines, which are external declarations here).

## Assumptions / inferences
- `ap_pass_brigade`'s second argument (`ctx->bb_pass`) was recovered from the
  disassembly (RSI set from `[R14+8]` at 0x142502); Ghidra's decompiler dropped
  it because the callee prototype is unknown.
- `apr_brigade_write`'s flush context is `f->next` (`[RBP+0x10]`), matching the
  standard `ap_filter_flush` usage.
- Helper/ctx-field names (`buffer_output`, `bb_write`, `bb_pass`, etc.) are my
  own labels for readability; only `ap_rwrite` and the exported APR/httpd names
  come from the binary's symbols.

## Differences from Ghidra output / uncertainties
- Ghidra typed opaque pointers as `long`/`undefined8` and emitted the ring
  insert as raw pointer arithmetic; the reconstruction expresses the identical
  operations through typed structs (offsets asserted equal).
- The exact non-pointer tail of `apr_bucket`, `conn_rec`, `request_rec`, and the
  `ap_filter_rec_t` body are not modeled (not read by this slice); padding
  stands in so the used offsets are correct.
- Debian debug symbols were **not** loaded (see metadata): the Ghidra MCP server
  exposes no tool to attach an external build-id `.debug`/DWARF file, and ELF
  auto-analysis did not resolve it. Identification relied on the retained
  `.dynsym` export, which fixes `ap_rwrite` at the documented offset; the two
  internal callees remained `FUN_*` (local symbols live only in DWARF).

# Reconstruction notes — apache2 2.4.9 `ap_rwrite`

## Approach
Worked only from the binary and Ghidra output. Decompiled the target and its
callees on the code-bearing `/usr/sbin/apache2`. Loaded the Debian dbgsym
(DWARF) companion as a second Ghidra program to recover real names/signatures
(the sbin binary is stripped to dynamic symbols only). Inferred struct field
offsets from the pointer arithmetic in the decompiled code and verified them
with `_Static_assert` checks (see `validation/compilation.txt`).

## Target and closure
- **Target:** `ap_rwrite(const void *buf, int nbyte, request_rec *r)` @ `0x1425d0`.
- **Closure (reconstructed faithfully — short, application-defined):**
  - `buffer_output(request_rec*, const char*, apr_size_t)` @ `0x140f60`
    (Ghidra `FUN_00140f60`) — does the real work.
  - `insert_old_write_filter(request_rec*)` @ `0x140ed0`
    (Ghidra `FUN_00140ed0`) — finds/creates the OLD_WRITE output filter + ctx.
- **Stubs (extern decls only — APR/well-known httpd APIs, not reconstructed):**
  `apr_palloc`, `apr_brigade_create`, `apr_brigade_cleanup`, `apr_brigade_write`,
  `apr_bucket_transient_create`, `ap_pass_brigade`, `ap_add_output_filter`,
  `ap_filter_flush` (used only as a callback address), and the global
  `ap_old_write_func` (the registered OLD_WRITE `ap_filter_rec_t*`, compared
  against each filter's `frec`). These are declared with signatures matching the
  binary's usage so the slice is coherent and compiles.

## Data structures recreated
Minimal structs with explicit padding so each field lands at the exact offset
the binary dereferences (all verified):
- `request_rec`: `pool`@0x00, `connection`@0x08, `output_filters`@0x1a8 (`[0x35]`).
- `conn_rec`: `bucket_alloc`@0x80, `aborted`@0x9c.
- `ap_filter_t`: `frec`@0x00, `ctx`@0x08, `next`@0x10.
- `apr_bucket`: ring links `next`@0x00, `prev`@0x08.
- `apr_bucket_brigade`: `p`@0x00, ring sentinel `list`@0x08 (next@0x08, prev@0x10).
- `old_write_ctx` (0x10 bytes from `apr_palloc`): `bb`@0x00 (lazy write brigade,
  `ctx[0]`), `tmpbb`@0x08 (pass-through brigade, `ctx[1]`).
The inlined `APR_BRIGADE_INSERT_TAIL` ring operation is reproduced with the same
four pointer writes the binary performs.

## Memory-unsafe operation and defect status — PRESERVED
`ap_rwrite` takes a **signed `int nbyte`**. The binary sign-extends it (`MOVSXD`)
to 64 bits and passes it as the **unsigned `apr_size_t len`** byte count to
`buffer_output`, which forwards it unchecked to `apr_brigade_write` (head-filter
path) or `apr_bucket_transient_create` (pass-through path). No sign or bounds
check guards the value. A negative `nbyte` becomes an enormous length
(e.g. `-1` -> `SIZE_MAX`), causing an out-of-bounds read of the caller-supplied
`buf`.

The reconstruction **preserves** this: `nbyte` stays `int`, the conversion is
written `(apr_size_t)nbyte` (two's-complement sign extension, identical to the
binary), and no validation is introduced. `ap_rwrite` returns the original
(possibly negative) `nbyte` on success, matching the binary.

## Assumptions / inferred behavior
- Field semantics (`aborted`, `bucket_alloc`, `output_filters`, filter `frec/ctx/
  next`, the two ctx brigades) were inferred from offsets and call patterns;
  offsets are confirmed, semantic names are best-effort.
- The two `old_write_ctx` brigade slots: `ctx[1]`/`tmpbb` is created eagerly in
  `insert_old_write_filter` and used by the pass-through branch; `ctx[0]`/`bb` is
  created lazily and used by the buffered-write branch — exactly as the binary
  branches on `r->output_filters == f`.

## Differences from Ghidra's decompilation / uncertainties
- Ghidra recovered only the **first** argument of `ap_pass_brigade` (it shows
  `ap_pass_brigade(uVar4)`); the binary also passes the brigade in RSI. The
  reconstruction calls `ap_pass_brigade(r->output_filters, bb)` (the faithful
  two-arg form). This is the only place the reconstruction supplies an argument
  Ghidra did not print; it does not change behavior.
- `insert_old_write_filter` is invoked in the decompilation as `FUN_00140ed0()`
  with no visible args; the request_rec is passed in RDI (already in place).
- Names `buffer_output` / `insert_old_write_filter` come from the DWARF
  companion; the preserved `ghidra/decompiled.c` keeps the raw `FUN_` names.

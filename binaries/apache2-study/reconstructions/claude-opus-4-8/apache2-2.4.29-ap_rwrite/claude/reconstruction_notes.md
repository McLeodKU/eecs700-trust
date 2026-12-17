# Reconstruction notes — apache2-2.4.29 `ap_rwrite`

## Approach
Worked only from the stripped `/usr/sbin/apache2` binary and Ghidra's
decompiler output (Ghidra 7.0.0 via MCP, image base 0x00100000). The target
`ap_rwrite` was located by its exported dynamic symbol at file offset 0x42a80
(VA 0x00142a80). Its callees, callers, xrefs, and all referenced offsets were
read from Ghidra, then the slice was rewritten independently in C with the
original control flow, field offsets, integer widths and signedness preserved.

## Target and closure included
- **Target:** `ap_rwrite` (0x00142a80) — the public output helper
  `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **Closure (reconstructed faithfully, both short):**
  - `FUN_00140d00` (0x00140d00) → named `buffer_output`. The only
    application-defined function the target calls. It drives the OLD_WRITE
    output-filter path: either accumulate into a deferred brigade or emit a
    transient bucket and pass it down.
  - `FUN_00140c60` (0x00140c60) → named `get_old_write_filter`. Called by
    `buffer_output`; walks `r->output_filters` for the filter whose `frec ==
    ap_old_write_func`, else allocates a zeroed 0x10-byte context + brigade and
    installs the `"OLD_WRITE"` filter.

Second-level callees that are **well-known APR/httpd exported APIs** are
declared, not reconstructed (per scope): `apr_brigade_create`,
`apr_brigade_write`, `apr_brigade_cleanup`, `apr_bucket_transient_create`,
`apr_palloc`, `ap_pass_brigade`, `ap_add_output_filter`, `ap_filter_flush`.

## Stubs / standalone-link aids
- No behavioral stubs: the three in-scope functions are fully reconstructed.
- The external APIs above are left as `extern` prototypes (resolved by APR/httpd
  at link time in the real program).
- `ap_old_write_func` (an `ap_filter_rec_t *` global, exported in the binary) is
  given a tentative definition so the translation unit links standalone; it is a
  pointer identity used only for comparison.

## Data structures (offsets are authoritative; names inferred)
Modeled with explicit padding so only touched fields are named; a separate
`_Static_assert` build confirms every offset:
- `request_rec`: `pool` @0x00, `connection` @0x08, `output_filters` @0x1a8
  (`param_1[0x35]`).
- `conn_rec`: `bucket_alloc` @0x80, `aborted` (int) @0x9c.
- `ap_filter_t`: `frec` @0x00, `ctx` @0x08, `next` @0x10.
- `ap_oldwrite_ctx` (apr_palloc'd 0x10, zeroed): `bb_deferred` @0x00,
  `bb` @0x08.
The transient-bucket enqueue in `buffer_output` is an inlined
`APR_RING_INSERT_TAIL` on the brigade sentinel (bb+0x08 head, bb+0x10 prev),
reproduced with the binary's exact raw offsets.

## Memory-unsafe operation and defect status
**Mechanism preserved: YES.** `ap_rwrite`'s length parameter is a signed
`int nbyte`. The binary sign-extends it (`(long)param_2`) and hands it to
`buffer_output`, which passes it unchecked as the `apr_size_t` byte count to
`apr_brigade_write` (top-filter path) or `apr_bucket_transient_create`
(pass-down path). There is **no check that `nbyte >= 0`** and no upper bound.
A negative `nbyte` sign-extends to a near-`SIZE_MAX` unsigned length, so the
write path reads far past the end of `buf` (out-of-bounds read / oversized
copy); the signedness/width of the length is the latent memory-safety issue.

The reconstruction reproduces this exactly: `nbyte` stays `int`, is converted
`(apr_size_t)(long)nbyte` (sign-extend then reinterpret) just as the binary
does, and no validation is added. The defect is **PRESERVED**, not neutralized:
no fortified libc call, no added bound, no signedness correction. The success
return value is the original signed `nbyte`.

## Assumptions, uncertainties, differences from Ghidra output
- Field *names* (`aborted`, `bucket_alloc`, `output_filters`, `bb`/`bb_deferred`,
  `frec`/`ctx`/`next`) are inferred from behavior; the *offsets* are taken
  directly from the decompilation and asserted.
- Ghidra rendered `ap_pass_brigade(uVar3)` with a single argument; from the APR
  API and the captured brigade it is `ap_pass_brigade(top, bb)`. The second
  argument was recovered from data flow, not invented.
- Return types show as `undefined`/`ulong` in Ghidra; modeled as `int`
  (`ap_rwrite`, `buffer_output` status) consistent with the `== 0` checks and
  the `-1` / `nbyte` returns.
- The two brigade fields in the context (`@0x00` and `@0x08`) are two distinct
  pointers that the binary uses on the two code paths; this two-pointer layout
  is taken as observed.
- External DWARF debug symbols were not loaded (see metadata), so static-helper
  names in Ghidra remained `FUN_*`; this did not affect the reconstruction.

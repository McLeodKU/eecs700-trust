# Reconstruction notes — apache2-2.4.16 `ap_rwrite` (BugSpray Q1)

## Approach
Worked only from the binary. Imported `/usr/sbin/apache2` (x86-64) into Ghidra,
ran auto-analysis, and separately imported the Debian `apache2-dbg` file so its
DWARF supplied the real names and parameter types. The dbgsym carries types only
(code sections are NOBITS, `size` = 1), so all decompiled code bodies come from
the stripped-of-static-names executable program; DWARF was used purely to name
the slice and recover signatures. Decompilation was cross-checked against the
instruction listing of `ap_rwrite`.

## Target and closure
- **Target:** `ap_rwrite(void *buf, int nbyte, request_rec *r)` → `int` @ 0x143360.
- **Closure (application-defined, reconstructed):**
  - `buffer_output(request_rec *r, char *str, apr_size_t len)` @ 0x1419f0 — the
    static helper `ap_rwrite` tail-calls; holds the actual write logic.
  - `insert_old_write_filter(request_rec *r)` @ 0x141960 — finds or installs the
    `OLD_WRITE` output filter and its context; called by `buffer_output`.
- These are the only application-defined callees. Everything else is
  well-known APR/httpd API and is left as an `extern` declaration (see below),
  not reconstructed.

## Stubs / stand-ins
Declared `extern` only (no bodies): `apr_palloc`, `apr_brigade_create`,
`apr_bucket_transient_create`, `ap_pass_brigade`, `apr_brigade_cleanup`,
`apr_brigade_write`, `ap_add_output_filter`, `ap_filter_flush`, and the globals
`ap_old_write_func` (OLD_WRITE filter identity) / `ap_filter_flush`. They stand
in for libapr/libaprutil/httpd; the slice compiles as an object without them
being defined and is never linked or run.

Data structures (`request_rec`, `conn_rec`, `ap_filter_t`,
`apr_bucket_brigade`, `apr_bucket`, and the 16-byte OLD_WRITE context) are
modelled with only the fields the slice touches, placed at the byte offsets
observed in the decompilation (e.g. `r->connection` @ +0x08,
`r->output_filters` @ +0x1a8, `conn->bucket_alloc` @ +0x80,
`conn->aborted` @ +0x9c, `f->ctx` @ +0x08, `f->next` @ +0x10).

## Memory-unsafe operation and defect status: PRESERVED
`ap_rwrite`'s length parameter is a signed `int nbyte`. The binary sign-extends
it to 64 bits (`MOVSXD RDX,ESI`) and passes it as the **unsigned** `apr_size_t
len` of `buffer_output`, which forwards it unchanged to
`apr_bucket_transient_create(str, len, ...)` and
`apr_brigade_write(..., str, len)`. A negative `nbyte` therefore becomes a
near-`SIZE_MAX` length, i.e. an out-of-bounds read over `buf` (classic
signed→unsigned length-conversion / missing-validation defect). There is no
bounds check or clamp anywhere in the slice.

The reconstruction keeps this exactly: `nbyte` stays `int`, the call casts
`(apr_size_t)(long)nbyte` to reproduce the sign extension, and `len` is passed
verbatim to the same APR writers. No fortified libc call, no added bound — the
defect is **preserved**, not neutralized.

## Assumptions / inferred behavior
- `r->connection->aborted` (int @ +0x9c) gates the function: nonzero → return -1.
- On success `ap_rwrite` returns `nbyte` (the binary returns the saved EBX).
- The OLD_WRITE context is two brigade slots: `bb` (lazily created in the
  "top filter" branch) and `bb2` (created at filter-insert time, used for the
  transient-bucket branch). Inferred from the two pointer slots and their uses.
- The bucket list insert is Ghidra's raw `APR_RING` tail-insert; reconstructed
  with equivalent typed pointer writes.

## Uncertainties / differences from Ghidra output
- Ghidra's decompiled `ap_rwrite` shows the call to `buffer_output` with only
  two arguments (it dropped the length); the disassembly (`MOVSXD RDX,ESI`)
  confirms the third argument is the sign-extended `nbyte`. The reconstruction
  follows the disassembly/DWARF (3 args), which is the binary's true behavior.
- Likewise Ghidra shows `ap_pass_brigade` with one argument; its real prototype
  takes `(filters, bb)`. The reconstruction passes the brigade that received the
  bucket (`ctx->bb2`); the filter argument is `r->output_filters`, as decompiled.
- Field names beyond those the slice reads/writes are not modelled; struct sizes
  in the reconstruction are not binary-identical (only the touched offsets are).

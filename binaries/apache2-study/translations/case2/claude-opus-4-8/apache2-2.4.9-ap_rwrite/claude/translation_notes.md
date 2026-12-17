# Translation notes — apache2 2.4.9 `ap_rwrite` (BugSpray Q2, Case 2)

## Approach
Direct binary→Rust recompilation. The program was read through Ghidra MCP's
**machine-level views only**: `disassemble_function` (ap_rwrite, buffer_output,
insert_old_write_filter), exported/dynamic symbols + Debian dbgsym for naming,
`read_memory` for the filter-name string, and the data reference at `0x0039bb40`.
**No decompiler tool was called and no C/pseudo-C intermediate was written.** Rust
was produced straight from the disassembly.

Ghidra views used: disassembly, function listing/symbols (`find_functions`,
`get_functions` signature/callees/callers), raw data bytes (`read_memory`),
cross-reference counts. Decompiler views: none.

## Target and closure
- **Target:** `ap_rwrite` @ `0x1425d0` — `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **Closure (application-defined, recompiled faithfully):**
  - `buffer_output` @ `0x140f60` — the real work; called by the whole `ap_r*` family.
  - `insert_old_write_filter` @ `0x140ed0` — finds/creates the OLD_WRITE output filter.
- **Closure (APR/httpd framework, modeled as documented stubs):** `apr_pcalloc`
  `0x133fe0`, `apr_brigade_create` `0x134360`, `apr_bucket_transient_create`
  `0x133510`, `apr_brigade_write` `0x1350b0`, `apr_brigade_cleanup` `0x134f30`,
  `ap_pass_brigade` `0x13f390`, `ap_add_output_filter` `0x13f1a0`, `ap_filter_flush`
  `0x13f3f0`. These are well-known framework APIs; their internals are out of scope,
  so each stub preserves only the contract the slice depends on.
- Globals: `ap_old_write_func` (pointer @ `0x0039bb40`); filter-name string
  `"OLD_WRITE"` @ `0x0017888d` (bytes `4f 4c 44 5f 57 52 49 54 45 00`).

## Quantities recovered from assembly
- **Calling convention / arg widths (SysV AMD64):** `ap_rwrite(RDI=buf, ESI=nbyte, RDX=r)`.
  `nbyte` is a **signed 32-bit int** (ESI); return value is 32-bit (EAX).
  `MOVSXD RDX,ESI` sign-extends it to the 64-bit `size_t` length passed to
  `buffer_output`.
- **Struct offsets** (read directly from the operands):
  - `request_rec`: `pool` @0x00, `connection` @0x08, `output_filters` @0x1a8.
  - `conn_rec`: `bucket_alloc` @0x80; abort/status bit-field word @0x9c (ap_rwrite
    does `MOV EAX,[c+0x9c]; TEST EAX,EAX`, i.e. tests the whole 32-bit word).
  - `ap_filter_t`: `frec` @0x00, `ctx` @0x08, `next` @0x10.
  - `apr_bucket_brigade`: `p` @0x00, ring head `list` @0x08 (`list.next` @0x08,
    `list.prev` @0x10), `bucket_alloc` @0x18. The ring sentinel `&bb->list`
    overlays an `apr_bucket` at `bb+0x08`.
  - `apr_bucket` (ring node): `link.next` @0x00, `link.prev` @0x08.
  - `old_write_filter_ctx`: allocated with `apr_pcalloc(pool, 0x10)` → **16 bytes,
    two pointers**: field @0x00 (lazy brigade used by the `apr_brigade_write`
    path) and field @0x08 (brigade created eagerly in `insert_old_write_filter`,
    used by the transient-bucket / `ap_pass_brigade` path).
- **Control flow of `buffer_output`:** `if (len == 0) return APR_SUCCESS;` then
  `f = insert_old_write_filter(r); ctx = f->ctx;` then branch on
  `r->output_filters == f`:
  - **== f** (old-write filter is the head): if `ctx->bb(@0)` is NULL create it via
    `apr_brigade_create`; tail-call `apr_brigade_write(ctx->bb, ap_filter_flush,
    f->next, buf, len)`.
  - **!= f** (other filters precede it): `b = apr_bucket_transient_create(buf, len,
    c->bucket_alloc)`; `APR_BRIGADE_INSERT_TAIL(ctx->bb_pass(@8), b)`; `rv =
    ap_pass_brigade(r->output_filters, bb); apr_brigade_cleanup(bb); return rv;`
- **`APR_BRIGADE_INSERT_TAIL`** reproduced exactly from the four stores at
  `0x140fc5–0x140fdb` (sentinel = `bb+8`; `b->next=sentinel; b->prev=sentinel->prev;
  sentinel->prev->next=b; sentinel->prev=b`).
- **`insert_old_write_filter`:** linear scan of `r->output_filters` for a filter
  whose `frec == *ap_old_write_func`; if none, `ctx = apr_pcalloc(pool, 0x10)`
  (zeroed), `ctx->[8] = apr_brigade_create(pool, c->bucket_alloc)`,
  `ap_add_output_filter("OLD_WRITE", ctx, r, c)` (which prepends the filter), then
  return `r->output_filters`.

## Memory-unsafe operation and its fate in Rust
The unsafe operation is **not** inside `ap_rwrite`'s own control flow — the function
just forwards the buffer. The latent defect is the **signed→unsigned length
conversion**: `nbyte` is a signed `int`, and `MOVSXD` sign-extends it to the
`size_t len` consumed downstream. A negative `nbyte` becomes an enormous unsigned
length (e.g. `-1 → 0xFFFFFFFFFFFFFFFF`). In C that length is then used by
`apr_bucket_transient_create(buf, len, …)` (a bucket that *references* `buf` without
copying) and by `apr_brigade_write(…, buf, len)` (which copies `len` bytes) — i.e.
an **out-of-bounds read of `buf`** driven by an untrusted/miscomputed length, with
no relationship enforced between `buf` and `len`.

In this Rust port:
- The signedness conversion is **reproduced faithfully and exactly**:
  `let len = (nbyte as isize) as usize;` yields the identical sign-extended value
  (the harness prints `-1 → 18446744073709551615`).
- **No over-read occurs.** The port never forms a slice `&buf[..len]` and never
  calls `slice::from_raw_parts(buf, len)`. The only way to actually read `len`
  bytes from the raw `buf` would be an explicit `unsafe` raw read, which this
  translation deliberately does not contain. The payload is carried as an opaque
  `*const u8` + `usize` to the stubs, which record `(ptr, len)` without
  dereferencing.

**Verdict: the memory-safety defect is neutralized (yes).** The dangerous numeric
value is still computed, but safe Rust refuses to turn a raw pointer + an
untrusted length into a memory access without an explicit `unsafe` dereference,
which is omitted. Expressed idiomatically with a `&[u8]` payload the defect cannot
even be stated (length is intrinsic to the slice). This matches the Q2 hypothesis:
the LLM Rust port removes the memory-safety defect while preserving observable
behavior for valid inputs (all four control-flow paths return the original binary's
results).

## `unsafe` usage
All `unsafe` here is **raw-pointer struct/graph traversal**, i.e. ordinary program
structure, not reproduction of the defect:
- `ap_rwrite` / `buffer_output` / `insert_old_write_filter`: dereference
  `request_rec`/`conn_rec`/`ap_filter_t`/`old_write_filter_ctx` through raw pointers,
  because the slice operates on the server's live C object graph (the ABI passes
  raw pointers).
- `brigade_insert_tail` and the brigade stubs: manipulate the APR intrusive
  circular doubly-linked ring via the sentinel overlaid at `bb+0x08`. This genuine
  pointer splice cannot be expressed in safe Rust and is kept minimal and commented.
- No `unsafe` block performs an unbounded/length-driven read of the payload buffer.

## Stubs — what they stand in for
- `apr_pcalloc`: zeroed 16-byte `old_write_filter_ctx` allocation (the only size used).
- `apr_brigade_create`: new empty brigade, ring initialised (`APR_RING_INIT`).
- `apr_bucket_transient_create`: records `(data, len)`; does **not** read the bytes
  (faithful: a transient bucket only references caller memory).
- `apr_brigade_write`: records `(str, nbyte)`; does **not** copy `nbyte` bytes.
  Returns `APR_SUCCESS`.
- `apr_brigade_cleanup`: resets the ring to empty.
- `ap_pass_brigade`: returns `APR_SUCCESS`.
- `ap_add_output_filter`: prepends a filter with `frec == ap_old_write_func`.
- `ap_filter_flush`: value used only as the flush callback pointer argument.

## Assumptions / uncertainties
- The field @0x9c of `conn_rec` is treated as a 32-bit word holding the abort/
  status bit-fields (`aborted:1` among them); the binary tests the whole dword, so
  the port tests `!= 0`. The exact bit layout of neighbouring bit-fields was not
  needed and is not modeled.
- `old_write_filter_ctx` is modeled as two brigade pointers because the 0x10-byte
  `apr_pcalloc` and the two distinct offsets (@0 and @8) are what the disassembly
  shows; field @0 (`bb`) is initialised lazily, field @8 (`bb_pass`) eagerly. The
  precise upstream field names are not asserted.
- Stubs return `APR_SUCCESS`; real APR return codes under error conditions are not
  modeled (out of scope — this is scoped verification of the target slice).
- The `main` harness exists only to make the slice buildable/runnable and to
  exercise each path; it is not part of the recompiled binary behavior.

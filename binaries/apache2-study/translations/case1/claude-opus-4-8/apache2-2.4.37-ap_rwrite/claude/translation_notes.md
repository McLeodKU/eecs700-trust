# Translation notes — apache2-2.4.37-ap_rwrite (BugSpray Q2, Case 1)

## Target and closure

- **Target:** `ap_rwrite` @ `0x00144430` (exported in `.dynsym`, file offset `0x44430`,
  matching the locator). C prototype recovered as
  `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **Application-defined closure (translated faithfully):**
  - `FUN_00142470` @ `0x00142470` — *buffer_output(r, str, len)*: the real worker;
    ap_rwrite's only non-library callee.
  - `FUN_001423d0` @ `0x001423d0` — *get_old_write_filter(r)*: locates/installs the
    OLD_WRITE output filter; called by buffer_output. Both are file-static (not in
    `.dynsym`), hence their `FUN_*` names.
- **External boundary (modeled as stubs, not translated):** `apr_brigade_create`,
  `apr_brigade_write`, `apr_brigade_cleanup`, `apr_bucket_transient_create`,
  `apr_palloc`, `ap_pass_brigade`, `ap_add_output_filter`, and the globals
  `ap_filter_flush` and `ap_old_write_func`. These are APR / httpd-core routines
  (well-known library behavior); translating them is out of scope per the task.

## Approach

Translated the three application functions from Ghidra's decompilation into
idiomatic, safe Rust. The APR/httpd objects the code walks (`request_rec`,
`conn_rec`, `ap_filter_t`, `apr_bucket_brigade`, `apr_bucket`, the OLD_WRITE ctx,
pool, bucket_alloc) are recreated as Rust structs carrying **only the fields the
slice touches**, named by recovered role. The C code manipulates a chain of raw
`ap_filter_t*`; this is modeled with an arena (`RequestRec::filters: Vec<Filter>`)
indexed by `Option<usize>` — the standard safe-Rust rendering of a C pointer list,
which also makes the `r->output_filters == f` identity comparison a plain index
comparison.

## How key quantities were recovered

- **Field offsets** (from the decompiled dereferences): `r+0x8` = `connection`;
  `conn+0x9c` = `aborted` (int); `conn+0x80` = `bucket_alloc`; `r+0x1a8`
  (word index `0x35`) = `output_filters`; `r+0x0` = `pool`. `ap_filter_t`:
  `+0x0` = `frec`, `+0x8` = `ctx`, `+0x10` = `next`. OLD_WRITE ctx is a 16-byte
  `apr_palloc(pool,0x10)` object with two brigade slots: `+0x0` (used by
  buffer_output's fast path, created lazily) and `+0x8` (created in
  get_old_write_filter, used by the transient/slow path).
- **Integer width / signedness:** `ap_rwrite`'s `nbyte` is a 32-bit **signed** int
  (`ESI`/`EBX`). The call to buffer_output sign-extends it (`MOVSXD RDX, ESI`) to a
  64-bit length; reproduced as `nbyte as i64`. Return value is `nbyte` (int) on
  success, `-1` otherwise.
- **Control flow:** `ap_rwrite` = `(conn->aborted == 0) && (buffer_output(...) == 0)`
  with C short-circuit (buffer_output only called when not aborted). buffer_output
  guards on `if (len != 0)`, splits into the fast path
  (`r->output_filters == f` → `apr_brigade_write`) and the slow path (transient
  bucket → `APR_BRIGADE_INSERT_TAIL` → `ap_pass_brigade` → `apr_brigade_cleanup`).
  get_old_write_filter's lookup walk (`head`, then `while (f = f->next)`) is
  reproduced exactly.

## Memory-unsafe operations and their fate in Rust

The slice holds no buffer of its own; its memory-unsafe operations are:

1. **Raw struct-offset pointer dereferences** chasing `request_rec` → `conn_rec`
   → `ap_filter_t` → ctx → brigade. In Rust these become type-checked field and
   arena-index access — no arbitrary-offset dereference is expressible.
2. **Manual circular doubly-linked-list insertion** (APR_BRIGADE_INSERT_TAIL):
   ```
   *plVar7 = lVar1 + 8;                      // b->next = &bb->sentinel
   plVar7[1] = *(long *)(lVar1 + 0x10);      // b->prev = bb->sentinel.prev
   **(undefined8 **)(lVar1 + 0x10) = plVar7; // bb->sentinel.prev->next = b
   *(long **)(lVar1 + 0x10) = plVar7;        // bb->sentinel.prev = b
   ```
   Four unchecked pointer writes. The observable effect is "append bucket at the
   tail", rendered as `brigade.buckets.push(bucket)` — bounds/ownership safe, with
   no raw pointer surgery that could corrupt list links.
3. **Unchecked length into a byte copy.** `nbyte` (signed int) flows, sign-extended,
   into `apr_bucket_transient_create`/`apr_brigade_write`, which copy/reference
   `len` bytes of `buf`. If `nbyte` is negative or larger than `buf`, the C path
   over-reads. In the Rust stubs the length is used as a slice bound
   (`&data[..len as usize]`), so a malformed length triggers a **bounds-check
   panic** rather than an over-read (test `negative_length_panics_instead_of_overread`).

**Neutralized? yes** for the translated application code: the raw dereferences and
manual link surgery become safe typed/arena operations, and a bad length panics
instead of over-reading. Caveat: the actual data copy lives inside APR
(`apr_brigade_write`), which is modeled as a stub, so the port demonstrates the
application-slice logic is memory-safe but does not re-implement APR's internal
buffers.

## `unsafe`

None. The entire port is safe Rust; no control/data-flow forced an `unsafe` block.

## Stubs (what they stand in for)

- `apr_brigade_create` → new empty `Brigade`.
- `apr_brigade_write` / `apr_bucket_transient_create` → copy `len` bounds-checked
  bytes into an owned `Bucket`.
- `apr_brigade_cleanup` → empties the brigade.
- `ap_pass_brigade` → returns `APR_SUCCESS` (no downstream filter chain run).
- `ap_add_output_filter` → installs a new OLD_WRITE filter at the chain head
  (the `conn` argument is dropped).
- `apr_palloc` → no-op; the ctx it allocates is an owned Rust value.
- `ap_filter_flush` → empty flush callback; `ap_old_write_func` → identity constant
  `AP_OLD_WRITE_FUNC`.

## Assumptions, uncertainties, differences from Ghidra

- The OLD_WRITE ctx's two brigade slots (`+0x0` fast, `+0x8` slow) are reproduced
  at the observed offsets; their exact APR-semantic names are inferred from usage,
  not from debug info (DWARF was not applied — see metadata).
- The filter chain is an index arena rather than heap pointers; identity
  (`r->output_filters == f`) is preserved via index equality.
- Stubs return success and do not model real network/filter side effects, so only
  the target slice's control/data flow and memory-safety posture are exercised,
  not end-to-end output. No part of the target function's own logic was omitted.

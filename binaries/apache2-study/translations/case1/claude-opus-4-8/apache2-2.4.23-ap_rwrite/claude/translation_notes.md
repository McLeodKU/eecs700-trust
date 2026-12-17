# Translation notes — apache2 2.4.23 `ap_rwrite` (BugSpray Q2, Case 1)

## Approach
Translated strictly from the stripped PIE binary via GhidraMCP decompilation.
Three application-defined functions form the closure; the APR/httpd library
routines they call are modeled by their observable data-path effect, not
transliterated. The port is an idiomatic safe-Rust Cargo crate (edition 2021,
no dependencies) with a tiny harness so the slice builds and runs.

## Target and closure (what was included and why)
- **`ap_rwrite` @ 0x0013f9e0** (target): public write entry; checks
  `conn->aborted`, delegates to the buffered-write helper, returns `nbyte` on
  success or `-1`.
- **`FUN_0013e230` @ 0x0013e230 → `buffered_output`** (closure): the real work.
  Locates the OLD_WRITE filter and either buffers via `apr_brigade_write` (when
  it is the topmost output filter) or appends a transient bucket and
  `ap_pass_brigade`s it downstream. Required — `ap_rwrite` is meaningless
  without it.
- **`FUN_0013e190` @ 0x0013e190 → `find_old_write_filter`** (closure): walks
  `r->output_filters` for the OLD_WRITE filter, creating/prepending it (ctx +
  brigade) when absent. Required by `buffered_output`.

### Modeled library APIs (not decompiled; `// APR MODEL` in source)
`apr_brigade_create`, `apr_brigade_write`, `apr_brigade_cleanup`,
`apr_bucket_transient_create`, `ap_pass_brigade`, `apr_palloc`,
`ap_add_output_filter`. These are standard APR/httpd behavior; only their
effect on the byte stream and APR status is reproduced. Globals
`ap_old_write_func` (filter-rec identity) and `ap_filter_flush` (flush callback)
are modeled — the frec identity as a static tag, the flush callback folded into
the brigade-write model.

## How key quantities were recovered
Struct field offsets came directly from the decompiler's raw pointer arithmetic:
- `request_rec`: `pool`@0x00 (`*param_1`), `connection`@0x08 (`param_1[1]`),
  `output_filters`@0x1a8 (`param_1[0x35]`).
- `conn_rec`: `bucket_alloc`@0x80 (`*(c+0x80)`), `aborted`@0x9c
  (`*(int*)(*(r+8)+0x9c)` in `ap_rwrite`).
- `ap_filter_t`: `frec`@0x00, `ctx`@0x08, `next`@0x10 (the `plVar4[2]` walk and
  the `*(f+0x10)` flush-ctx argument).
- `apr_bucket_brigade`: `p`@0x00, `list.next`@0x08, `list.prev`@0x10,
  `bucket_alloc`@0x18 — recovered from the INSERT_TAIL splice
  (`*plVar6 = lVar1+8; plVar6[1] = *(lVar1+0x10); **(lVar1+0x10)=plVar6;
  *(lVar1+0x10)=plVar6`), which treats `brigade+8` as the ring sentinel.
- `apr_bucket`: ring link `next`@0x00, `prev`@0x08 (`*plVar6`, `plVar6[1]`).
- OLD_WRITE ctx: 16 bytes from `apr_palloc(pool,0x10)`; word 0 = lazily-created
  buffered brigade, word 1 = pass-through brigade.
- **Integer width/signedness**: `nbyte` is a 32-bit **signed** `int` in
  `ap_rwrite`; it is widened with `(long)param_2` (sign extension) before the
  helper, and then consumed as an unsigned `apr_size_t` by the APR writers. The
  port carries `nbyte: i32`, passes `nbyte as i64` into `buffered_output`, and
  reconstructs the size with `(nbyte as u64) as usize` — faithfully reproducing
  the signed→wide→unsigned chain.

## Memory-unsafe operation(s) and their fate in Rust
The memory-unsafe behavior is a **signed length used as an unsigned size**: a
negative `nbyte` sign-extends to a negative `long`, which reinterpreted as
`apr_size_t` is an enormous value. In the C binary that huge size flows into
`apr_brigade_write` / `apr_bucket_transient_create` and drives an
out-of-bounds copy/read of the caller's buffer (classic length-confusion
memory-safety defect). The raw `APR_RING` tail-splice in `FUN_0013e230` is a
second cluster of unchecked raw-pointer writes.

In this Rust port:
- The byte source is modeled as a `&[u8]` slice, which **carries its true
  length**. The length is recomputed faithfully as `(nbyte as u64) as usize`,
  but the subsequent copy `data[..len]` is **bounds-checked**: a bogus/huge/
  sign-extended `len` triggers a deterministic **panic** instead of reading or
  writing out of bounds. Demonstrated by the `should_panic` test
  `negative_length_panics_instead_of_overrunning`.
- The `APR_RING` tail-splice is expressed as a safe `Vec::push`
  (`Brigade::insert_tail`), eliminating the raw-pointer writes entirely.

**Defect neutralized: YES** — safe Rust's slice bounds check converts the
length-confusion out-of-bounds access into a panic; no raw-pointer memory
corruption path remains.

## `unsafe` blocks
**None.** The recovered behavior (append bytes, splice a bucket, walk a filter
list) is fully expressible in safe Rust, so no `unsafe` was needed or used.

## Assumptions, uncertainties, and differences from the decompilation
- `request_rec`/`conn_rec`/`ap_filter_t`/`apr_bucket_brigade` field *names* are
  conventional APR/httpd names inferred from offsets and usage; only the offsets
  are directly observed.
- `ap_filter_flush` + its ctx (`f->next`) govern *when* the internal write
  buffer spills downstream; that timing is not reproduced (it has no effect on
  the final observable byte stream for the modeled sink), only the data append.
- Transient buckets reference caller memory without copying in real APR; the
  model materializes the referenced bytes, which is where the length is
  consumed — the correct place for the bounds check to surface.
- The `sink` field on `RequestRec` and the `main`/test harness are NOT part of
  the binary; they stand in for the downstream filter stack and make the slice
  runnable. Clearly marked in source.
- No attempt was made to reproduce buffer-fill/auto-flush thresholds inside
  `apr_brigade_write`; out of scope for a function-scoped port.

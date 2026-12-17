# ap_rwrite (Apache httpd 2.4.23, amd64) — direct binary→Rust recompilation

BugSpray Q2, Case 2. Production binary → LLM + GhidraMCP → Rust. **No decompiler
output was used and no intermediate C reconstruction was written** (neither in a
file nor as reasoning-as-artifact). All structure was recovered from machine-level
views only.

## Ghidra MCP views used
- `import_file` — imported the stripped binary, then the Debian dbgsym ELF
  (`.../usr/lib/debug/usr/sbin/apache2`) to recover names/prototypes. Debug symbols
  **were loaded**.
- `disassemble_function` — raw instruction listings for the target and all three
  application-defined closure functions (saved verbatim to `ghidra/disassembly.asm`).
- `get_functions` with `fields=signature,callees,callers,entry_point` — call graph
  and (from dbgsym) prototypes. `decompiled: false` in every response.
- `read_memory` — read the `"OLD_WRITE"` string at `0x1796d5`.
- `list_data_items_by_xrefs` — identified the global at `0x39ee80` as
  `ap_old_write_func`.

No `decompile_function` / `force_decompile` / `refs` / `decompiled_code` field was
ever requested.

## Target and closure
- **Target:** `ap_rwrite` @ `0x0013f9e0` — `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **Closure (recompiled from assembly):**
  - `buffer_output` @ `0x0013e230` — the static worker ap_rwrite calls (shared with
    ap_rputc/ap_rvputs/ap_vrprintf).
  - `insert_old_write_filter` @ `0x0013e190` — finds/creates the OLD_WRITE output filter.
  - `ap_filter_flush` @ `0x0013c3f0` — flush callback passed by reference to
    `apr_brigade_write`; included for completeness.
- **Closure (modeled as faithful stubs):** `apr_bucket_transient_create`,
  `apr_brigade_write`, `apr_brigade_create`, `apr_brigade_cleanup`, `ap_pass_brigade`,
  `ap_add_output_filter`, `apr_palloc`. These are standard APR / httpd-core routines;
  per scope they are modeled by Rust equivalents that reproduce only the behavior the
  slice observes (byte buffering, bucket insertion order, flush/cleanup, success return).

## Quantities recovered from assembly
- **Calling convention / args:** System V AMD64. `ap_rwrite`: RDI=buf, ESI=nbyte(int),
  RDX=r. `buffer_output`: RDI=r, RSI=str, RDX=len. Confirmed against dbgsym prototypes.
- **Struct field offsets** (from `MOV` displacements, no decompiler):
  - `request_rec`: +0x00 pool, +0x08 connection, +0x1a8 output_filters.
  - `conn_rec`: +0x80 bucket_alloc, +0x9c aborted.
  - `ap_filter_t`: +0x00 frec, +0x08 ctx, +0x10 next.
  - OLD_WRITE ctx: `apr_palloc(pool, 0x10)` ⇒ 16 bytes; +0x00 buffered-write brigade
    (lazily created in `buffer_output`), +0x08 brigade created at insert time
    (used by the flush path). Both slots zeroed at creation (`MOV qword ptr [..],0x0`).
- **Integer widths/signedness:** `nbyte` is a 32-bit **signed** int; `len`/return of
  `buffer_output` is 64-bit `apr_size_t`. The target widens via **`MOVSXD RDX,ESI`**
  (sign extension), and `buffer_output` branches on `TEST RDX,RDX` (len==0 → APR_SUCCESS).
- **Control flow of `buffer_output`:** `f = insert_old_write_filter(r)`; compare
  `f == r->output_filters`. If `f` is the chain head → buffered path: lazily
  `apr_brigade_create` into ctx+0x00, then tail-call
  `apr_brigade_write(bb, ap_filter_flush, f->next, str, len)`. Else → flush path: build a
  transient bucket over `(str,len)`, `APR_BRIGADE_INSERT_TAIL` into ctx+0x08
  (the four-MOV sentinel splice at 0x13e29f–0x13e2b5), `ap_pass_brigade(r->output_filters, bb)`,
  then `apr_brigade_cleanup(bb)`, returning that status.
- **`insert_old_write_filter`:** walks `output_filters` via `next` (+0x10) comparing
  `frec` (+0x00) against the global `ap_old_write_func` (`0x39ee80`); on miss, allocates
  ctx, creates a brigade at ctx+0x08, and `ap_add_output_filter("OLD_WRITE", ctx, r, c)`
  (string `0x1796d5`), returning the new head.

## Memory-safety analysis
The original’s latent hazard is a **signed-int → unsigned size_t widening**: `ap_rwrite`
accepts `int nbyte` and sign-extends it (`MOVSXD`) into the `apr_size_t len` handed to
`buffer_output`/`apr_brigade_write`/`apr_bucket_transient_create`. A **negative** `nbyte`
(or any `nbyte` larger than the real `buf` allocation) becomes an enormous length; in C
the downstream copy/transient treats `buf` as that many bytes → **heap/stack over-read**
past the caller’s buffer. There is no stack buffer inside this slice; the defect is a
length/bounds problem, not a fixed-size stack overflow.

**Outcome in Rust: neutralized (by bounds-checked slicing).** The sign-extension itself
is reproduced faithfully (`let len = nbyte as i64 as usize;`), so the dangerous length
value is still computed. But every point that would read the bytes goes through a checked
slice of the caller’s `&[u8]` — `str_[..len]` in `apr_brigade_write` and `buf[..len]` in
`apr_bucket_transient_create`. If `len` exceeds the real buffer length, Rust performs a
bounds check and **panics** instead of reading out of bounds. The memory-unsafe over-read
is thus converted into a safe, deterministic panic; no out-of-bounds access occurs.

I deliberately did **not** reproduce the over-read with `unsafe`
(`slice::from_raw_parts`), since the control/data flow does not require it and doing so
would amount to building a crash/over-read primitive. The faithful, idiomatic Rust
expression of the same logic is the bounds-checked slice.

## `unsafe` usage
None. The entire slice is expressible in safe Rust.

## Stubs — what they stand in for
Each stub (see `function_inventory.csv`, `translation_status=stubbed`) models standard
APR/core behavior: `apr_brigade_create` → empty brigade; `apr_brigade_write` → append
`str[..nbyte]` as a bucket; `apr_bucket_transient_create` → bucket referencing
`buf[..len]`; `apr_brigade_cleanup` → drop buckets; `ap_pass_brigade` → success (payload
"sent"); `ap_add_output_filter` → prepend filter to head; `apr_palloc` → Rust ownership.

## Assumptions / uncertainties
- Pointer identities are modeled as indices into `output_filters` (index 0 = head), which
  captures the only pointer comparison the code makes (`f == r->output_filters`). The
  `next` link is represented by list ordering rather than an explicit pointer.
- The ctx two-brigade layout (ctx+0x00 for the buffered path, ctx+0x08 for the flush path)
  is taken directly from the disassembled offsets; the exact upstream struct field names
  are not needed for behavioral fidelity.
- `apr_brigade_write`'s internal flush-threshold logic is not observable for a single
  small write, so the stub appends without flushing; `ap_filter_flush` is included but not
  exercised by the normal-path harness.
- `conn_rec.aborted` (+0x9c) is read as a 32-bit word; it is a bitfield group in the
  original, but only its zero/nonzero value is tested here, which is faithful.

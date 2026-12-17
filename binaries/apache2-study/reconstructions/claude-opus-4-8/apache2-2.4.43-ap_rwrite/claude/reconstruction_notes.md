# ap_rwrite reconstruction notes (apache2 2.4.43, BugSpray Q1)

## Approach
Analyzed the stripped `apache2` binary in Ghidra via MCP. The exported dynamic
symbol `ap_rwrite` is at `0x00144e00` (offset `0x44e00`, image base `0x100000`).
The Debian dbgsym ELF was imported and auto-analyzed (3002 DWARF-named
functions); its `.text` is NOBITS so it produces no decompilation, but its DWARF
signatures named the two static callees and confirmed parameter types/offsets.
Decompiled C in `ghidra/decompiled.c` is the stripped binary's actual output.

## Target and closure
- **Target:** `ap_rwrite(const void *buf, int nbyte, request_rec *r)` @ `0x144e00`.
- **Closure (reconstructed faithfully — short):**
  - `buffer_output` (`FUN_00142c50` @ `0x142c50`) — the single callee of
    `ap_rwrite`; does the real work.
  - `insert_old_write_filter` (`FUN_00142bc0` @ `0x142bc0`) — called by
    `buffer_output`; finds/creates the OLD_WRITE output filter and its ctx.
- **Stubbed (large httpd core — out of scope to reconstruct):** `ap_pass_brigade`,
  `ap_add_output_filter`.
- **Declared via headers (well-known APR):** `apr_palloc`, `apr_brigade_create`,
  `apr_brigade_write`, `apr_bucket_transient_create`, `apr_brigade_cleanup`.
- **Externs:** `ap_filter_flush` (brigade flush callback), `ap_old_write_func`
  (global `ap_filter_rec_t*` compared against `f->frec`).

Data structures recreated with only the touched fields, at observed offsets:
`request_rec` (pool 0x00, connection 0x08, output_filters 0x1a8),
`conn_rec` (bucket_alloc 0x80, aborted 0x9c), `ap_filter_t` (frec 0x00, ctx 0x08,
next 0x10), `apr_bucket_brigade` (ring head list.next/prev at 0x08/0x10),
`apr_bucket` (link next/prev at 0x00/0x08), and `old_write_filter_ctx` (0x10
bytes with brigade slots at 0x00 and 0x08).

## Stubs
`harness.c` holds no-op stubs for the APR/httpd entry points plus a `main`, used
only to prove the slice links and type-checks. They are clearly marked and are
not faithful reconstructions of those functions.

## Memory-unsafe operation and preservation
`ap_rwrite` takes **`int nbyte` (signed)**. The binary sign-extends it
(`MOVSXD RDX,ESI`) and passes it as `buffer_output`'s **`apr_size_t len`
(unsigned 64-bit)** with **no range/bounds check**. A negative `nbyte` becomes a
huge `len` that flows directly into `apr_brigade_write(...,len)` (top-of-stack
path) or `apr_bucket_transient_create(str,len,...)` (pass-through path) as the
byte count — an unchecked signed→unsigned length used to size a buffer/bucket
write (potential massive over-read / overflow).

**The reconstruction PRESERVES this defect:** `ap_rwrite` keeps
`buffer_output(r, buf, (apr_size_t)(long)nbyte)` — the signed sign-extension and
unsigned reinterpretation are reproduced exactly, and no bounds check is added.
`buffer_output` forwards `len` unchanged to the APR calls. Nothing is fortified,
narrowed, or clamped.

## Assumptions / inferred behavior
- `buffer_output`'s top-of-stack branch uses the ctx brigade slot at **offset
  0x00** (`ctx->bb0`), while `insert_old_write_filter` and the pass-through
  branch use the slot at **offset 0x08** (`ctx->bb`). Both slots are reproduced
  verbatim; the two-slot layout is taken from the binary, not from assumed
  upstream source (real source may differ).
- The 3rd argument to `apr_brigade_write` is `f->next` exactly as the binary
  reads `*(f+0x10)` (upstream source conventionally passes `f`; preserved as-is).
- Ghidra rendered `ap_pass_brigade` with one visible argument; its second
  argument (the brigade) was lost by the decompiler. The reconstruction passes
  the brigade just built (`ctx->bb`), matching `ap_pass_brigade(filter, bb)`.
  This is an inference from the surrounding dataflow, flagged here.

## Uncertainties / differences from Ghidra output
- `request_rec`/`conn_rec` padding is synthetic (only named fields are placed at
  real offsets); total struct sizes are not meant to match the originals.
- `old_write_filter_ctx` field names (`bb0`, `bb`) are ours; true upstream names
  are unknown.
- Everything else (control flow, the brigade ring tail-insert surgery, integer
  widths/signedness, the defect) mirrors the decompilation.

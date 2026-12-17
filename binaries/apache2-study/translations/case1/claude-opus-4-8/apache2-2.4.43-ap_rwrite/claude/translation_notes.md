# Translation notes — apache2-2.4.43 `ap_rwrite` (BugSpray Q2, Case 1)

## Target and closure

**Target:** `ap_rwrite` @ `0x00144e00` (exported dynamic symbol; image base `0x100000`,
file offset `0x44e00`).

Recovered C signature: `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.

`ap_rwrite` is a thin wrapper. It checks `r->connection->aborted` and, if the
connection is live, delegates the real work to an internal helper, returning
`nbyte` on success or `-1` otherwise.

**Application-defined closure (translated faithfully):**

| Ghidra name   | Addr         | Role in httpd (recovered)                                   |
|---------------|--------------|-------------------------------------------------------------|
| `FUN_00142c50`| `0x00142c50` | `buffer_output` — route data through the OLD_WRITE filter   |
| `FUN_00142bc0`| `0x00142bc0` | find the existing OLD_WRITE output filter, or create it     |

These two are internal/static (names not in `.dynsym`, so Ghidra left them
`FUN_*`). They are short and are translated in full.

**Library / core callees (modeled as stubs — standard APR/httpd behavior, not
translated from source):** `apr_brigade_create`, `apr_brigade_write`,
`apr_bucket_transient_create`, `ap_pass_brigade`, `apr_brigade_cleanup`,
`apr_palloc`, `ap_add_output_filter`, and `ap_filter_flush` (used only as a
callback address). Pulling their bodies in would mean translating a large slice
of APR and the filter chain, which is out of scope ("minimal closure").

**Global referenced:** `ap_old_write_func` @ `0x001aa0a0` — the `ap_filter_rec_t*`
identifying the OLD_WRITE filter. The lookup compares `f->frec` against it by
pointer identity. Modeled as a process global set up once in the harness.

## How key quantities were recovered

- **Struct offsets** come straight from the decompiled member accesses and were
  cross-checked against the disassembly of `FUN_00142bc0`
  (`MOV RAX,[RDI+0x1a8]` → `request_rec.output_filters`; `[RAX+0x10]` →
  `ap_filter_t.next`; `MOV RDX,[0x001aa0a0]` → `ap_old_write_func`):
  - `request_rec`: `pool` @ +0x00, `connection` @ +0x08, `output_filters` @ +0x1a8 (`0x35*8`).
  - `conn_rec`: `bucket_alloc` @ +0x80, `aborted` @ +0x9c.
  - `ap_filter_t`: `frec` @ +0x00, `ctx` @ +0x08, `next` @ +0x10.
  - OLD_WRITE `ctx`: 16 bytes (`apr_palloc(pool, 0x10)`), zeroed; `bb` @ +0x00, `tmp_bb` @ +0x08.
  - `apr_bucket_brigade`: ring head at +0x08 (`list.next`) / +0x10 (`list.prev`);
    the intrusive bucket link is the first member of `apr_bucket`.
- **Integer widths/signedness:** `nbyte` is a signed 32-bit `int` (kept as `c_int`).
  `ap_rwrite` sign-extends it with `(long)param_2` before calling `buffer_output`
  (kept as `nbyte as c_long`). `buffer_output` then passes that `c_long` where
  APR expects an unsigned `apr_size_t` (`u64`); this implicit signed→unsigned
  conversion is preserved as `len as AprSize`.
- **Ring insertion (`APR_BRIGADE_INSERT_TAIL`)** was reconstructed from the four
  pointer stores in the non-top-filter branch; the sentinel element is the ring
  head at `&bb->list_next` (address `bb+0x08`).

## Translation approach

A single-file `#![no_dependencies]` crate (`src/main.rs`, edition 2021, std only).
The `request_rec`/`conn_rec`/`ap_filter_t`/brigade/bucket types are recreated as
`#[repr(C)]` structs whose field offsets match the binary (explicit padding
fields where the binary skips data the slice never reads). The three application
functions are translated to preserve control flow, data flow, and the pointer/
length plumbing exactly. Stubs implement the APR/core callees with the minimal
behavior the slice depends on (empty ring init, record-only write, transient
bucket wrap, filter prepend).

## Memory-unsafety analysis (Q2)

The historically interesting operation is the **caller-controlled signed length**:
`int nbyte` → sign-extended to `long` → passed as unsigned `apr_size_t` to the
APR copy/bucket routines. A negative or oversized `nbyte` becomes a huge
`apr_size_t`, and the eventual `memcpy` inside APR (`apr_brigade_write`) would
read far past `buf` — an out-of-bounds read. Neither `ap_rwrite` nor
`buffer_output` validates `nbyte` against the real size of `buf`; they only test
`nbyte != 0`.

**What happens in this Rust port — verdict: UNCLEAR (defect is latent in a
stubbed callee, not in the translated slice).** Reasoning:

- The actual byte read lives in `apr_brigade_write` / APR bucket internals, which
  are **out of the translated scope** and are stubbed. The translated slice
  (`ap_rwrite` + `buffer_output` + filter lookup) never dereferences `buf` for
  `nbyte` bytes itself — it only passes the pointer and length onward. So within
  the slice there is no OOB access to neutralize or reproduce.
- The translation **faithfully preserves** the dangerous value flow: the signed
  `c_int` → `c_long` → `u64` chain is reproduced exactly, so the same oversized
  length would reach the (stubbed) copy routine.
- Safe Rust *would* neutralize the defect **if** `buf`+`nbyte` were remodeled as a
  bounded `&[u8]`: the length would then be intrinsic and a negative count could
  not be expressed. We deliberately did **not** do that, because it changes the
  function's contract/signature and would not be a faithful translation of the
  binary's `(void*, int)` interface. Instead we keep the faithful raw-pointer
  interface, which is why `unsafe` is required.
- Per the study's safety rules, the `apr_brigade_write` stub records `(ptr, len)`
  but intentionally does **not** perform the copy, so this artifact does not emit
  an OOB-read trigger.

Net: the port does not itself contain the unsafe copy, so it neither demonstrably
fixes nor demonstrably reproduces the defect; faithfulness of the length flow is
preserved, and whether safety holds depends entirely on the (external) APR copy
that was stubbed. Recorded as **unclear**.

## `unsafe` blocks

All translated logic and stubs are `unsafe fn`s operating on raw pointers into
C-layout structs — unavoidable because the faithful interface is pointer-based
(`request_rec*`, `ap_filter_t*`, intrusive brigade ring) and mirrors the binary's
memory accesses. There is no `unsafe` used to *recreate* a bug; it exists only to
express the pointer/struct access the original performs. The ring manipulation,
field reads at recovered offsets, and `ap_old_write_func` global access are the
specific operations requiring `unsafe`.

## Assumptions, stubs, and differences from Ghidra output

- **Stubs** (clearly marked `STUB` in source): the eight APR/core callees above.
  They model well-known behavior only; they are not reverse-engineered bodies.
- **`main`** is a stub harness required to build an executable and exercise the
  slice (top-filter accumulation path, transient-bucket pass-down path, and the
  aborted-connection short-circuit). It is not part of httpd.
- **Ghidra dropped call arguments** in two places due to the stripped ABI:
  `FUN_00142bc0()` is really `find_or_create_old_write(r)`, and
  `ap_pass_brigade(uVar3)` is really `ap_pass_brigade(r->output_filters, bb)`.
  Both are restored in the Rust port and annotated.
- Padding fields in the structs cover binary regions the slice never touches;
  their internal layout is not claimed to be complete `request_rec`/`conn_rec`.
- `aborted` is a `:1` bitfield in real httpd; the binary reads a full `int` at
  +0x9c, so it is modeled as `c_int` (faithful to the decompiled access).

## Uncertainties

- The precise semantics of the stubbed APR functions beyond what the slice relies
  on are not reproduced.
- Whether the real defect manifests as a crash, over-read, or is caught upstream
  depends on APR internals not in scope here.

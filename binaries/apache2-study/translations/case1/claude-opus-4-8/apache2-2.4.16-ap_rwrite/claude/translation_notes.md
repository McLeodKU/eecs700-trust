# Translation notes — apache2-2.4.16-ap_rwrite (BugSpray Q2, Case 1)

## Target and closure

- **Target:** `ap_rwrite` @ `0x00143360` — exported symbol
  `AP_DECLARE(int) ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **Application-defined closure (translated faithfully):**
  - `buffer_output` (`FUN_001419f0` @ `0x001419f0`) — static; the real writer.
  - `insert_old_write_filter` (`FUN_00141960` @ `0x00141960`) — static; finds or
    installs the `OLD_WRITE` output filter.
- **Runtime closure (modeled as in-crate stubs):** `apr_palloc`,
  `apr_brigade_create`, `apr_brigade_cleanup`, `apr_brigade_write`,
  `apr_bucket_transient_create`, `ap_pass_brigade`, `ap_add_output_filter`.
  These are well-known APR / apache filter-chain primitives; per scope they are
  modeled with Rust equivalents rather than translated. Each stub keeps the
  observable contract the slice relies on (success status; and, where relevant,
  the read of `len` bytes from `buf`).
- **Global referenced:** `ap_old_write_func` — the function identity compared
  against each filter node to detect an existing `OLD_WRITE` filter; modeled by
  the constant tag `AP_OLD_WRITE_FUNC`.

The static callee names were recovered from the Debian dbgsym symbol table
(`.../usr/lib/debug/usr/sbin/apache2`, `.symtab`), which maps
`0x419f0 -> buffer_output` and `0x41960 -> insert_old_write_filter`
(offsets relative to the 0x100000 image base used in-container → file offsets
0x419f0 / 0x41960). Ghidra left them as `FUN_*` because the loaded binary keeps
only its dynamic symbol table.

## How key quantities were recovered

- **Struct field offsets** (from Ghidra array indexing on `undefined8 *`):
  - `request_rec`: `pool` @ 0x00 (`*param_1`), `connection` @ 0x08 (`param_1[1]`),
    `output_filters` @ 0x1a8 (`param_1[0x35]`).
  - `conn_rec`: `bucket_alloc` @ 0x80, `aborted` @ 0x9c (the `int` tested by
    `ap_rwrite`).
  - `ap_filter_t`: func/identity @ [0], `ctx` @ [1], `next` @ [2].
  - `OLD_WRITE` ctx: `apr_palloc(pool, 0x10)` = two pointer slots; slot [1] is
    the brigade pre-created at insert, slot [0] the lazily-created brigade used
    when the filter is the top output filter.
- **Integer width / signedness (the safety-critical point):** `ap_rwrite`'s
  `nbyte` is a signed 32-bit `int`. The disassembly at `0x143372` is
  `MOVSXD RDX, ESI` — the 32-bit `nbyte` is **sign-extended** to 64 bits and
  then consumed by `buffer_output` as an unsigned `apr_size_t len`. Ghidra's
  decompiler elided this third argument at the call site (it shows
  `FUN_001419f0(param_3, param_1)`), but the disassembly and `buffer_output`'s
  use of `param_3` as the length make it unambiguous. The Rust port reproduces
  the widening exactly: `let len: usize = (nbyte as i64) as usize;`.
- **Return behavior:** `-1` (0xffffffff) on aborted connection or writer error;
  otherwise `nbyte` is returned (the binary moves `EBX = nbyte` into `EAX`).

## Memory-safety analysis (research question Q2)

- **Original unsafe operation:** a negative or otherwise out-of-range `nbyte`
  is sign-extended to a very large `apr_size_t` and flows, unchecked, into
  `apr_bucket_transient_create(buf, len, ...)` / `apr_brigade_write(..., buf,
  len)`. In the native binary those create/append `len` bytes starting at `buf`
  with no validation against the real size of the caller's buffer — an
  out-of-bounds read (and potential large copy) governed solely by a
  caller-supplied signed length.
- **Status in the Rust port: NEUTRALIZED (by bounds check / panic).** `buf` is
  modeled as a `&[u8]` carrying the caller's true length, and the stubs that
  consume `len` do so via `buf[..len]`. In safe Rust this slice access is
  bounds-checked: a `len` larger than the buffer (including the huge value a
  negative `nbyte` produces) panics instead of reading out of bounds. The
  `#[should_panic]` test `negative_nbyte_is_neutralized_by_bounds_check`
  demonstrates this. The sign-extension itself is preserved faithfully; what
  changes is that the *use* of the oversized length is checked rather than UB.
- No behavior was changed to "fix" the defect: the neutralization is a natural
  consequence of safe Rust slice semantics, exactly as the task anticipates.

## `unsafe` usage

None. The entire port is safe Rust; no `unsafe` block was required. The control
and data flow do not need raw-pointer aliasing once `buf` is modeled as a slice,
so reproducing the bug via `unsafe` was deliberately avoided (per task guidance).

## Assumptions, stubs, and differences from Ghidra output

- The APR brigade / bucket machinery is abstracted: a `Brigade` is a tail-ordered
  `Vec<Vec<u8>>`, and `APR_RING_INSERT_TAIL` (the pointer surgery in
  `buffer_output`'s non-top branch) is modeled as `push` to that list. This is a
  behavioral model (bucket appended at the tail), not a byte-exact replica of the
  APR ring structure.
- The output-filter chain uses `Rc<RefCell<ApFilter>>` so that node identity can
  be compared (`Rc::ptr_eq`), matching the binary's `lVar5 != r->output_filters`
  "is this the top filter?" test, and so `ap_add_output_filter` can prepend a
  node as the runtime does.
- `ap_pass_brigade` and the brigade operations return `APR_SUCCESS`; the port
  models success paths, as there is no live filter chain to drive.
- The harness in `main` and the unit tests exercise the normal top-filter write
  path, the aborted-connection early return, the zero-length early return, and
  the neutralized negative-length path.
- Ghidra rendered `ap_rwrite`'s call to `buffer_output` with two arguments; the
  third (the length) was recovered from disassembly as noted above. This is the
  only material divergence from the literal decompiled text.

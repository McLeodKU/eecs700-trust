# Translation notes — apache2 2.4.9 `ap_rwrite` (BugSpray Q2, Case 1)

## Scope / approach
Function-scoped port driven entirely from the binary and GhidraMCP output
(`../ghidra/decompiled.c`). I translated the target plus the two
application-defined helpers it transitively calls, and modeled the APR/httpd
library symbols as in-crate stubs so the slice is coherent, compilable and
runnable.

### Target + closure (and why)
| Binary symbol | Rust name | Why included |
|---|---|---|
| `ap_rwrite` @ 0x1425d0 | `ap_rwrite` | target |
| `FUN_00140f60` @ 0x140f60 | `buffer_output` | directly called by target; performs the actual write |
| `FUN_00140ed0` @ 0x140ed0 | `old_write_setup` | called by `buffer_output`; sets up/locates the OLD_WRITE output filter |

Both helpers are **static** in the binary, so Ghidra recovered them only as
`FUN_<addr>`; the role-based names here are mine. The binary's own symbol table
gave names to `ap_rwrite` and the library imports (366 of 3545 functions remain
`FUN_`-named; **no separate Debian dbgsym was applied** — see metadata).

### Stubs (library symbols with no body in this binary)
`apr_palloc`, `apr_brigade_create`, `apr_bucket_transient_create`,
`apr_brigade_write`, `ap_pass_brigade`, `apr_brigade_cleanup`,
`ap_add_output_filter`, the `ap_filter_flush` function pointer, and the
`ap_old_write_func` global. These are APR/httpd-core, not application code. The
stubs do the minimum needed to keep the control/data flow and pointer surgery
well-defined (real allocations, a correctly-initialized bucket ring, filter
installation); they are **not** faithful APR reimplementations and do not copy
payload bytes. Each is marked `STUB` in `src/main.rs`.

## How key quantities were recovered
- **Struct offsets** read directly from the decompiler's pointer arithmetic:
  `request_rec` pool@0x00, connection@0x08 (`+8`), output_filters@0x1a8
  (index `0x35`); `conn_rec` bucket_alloc@0x80, aborted@0x9c; `ap_filter_t`
  frec@0x00, ctx@0x08, next@0x10; OLD_WRITE ctx = `apr_palloc(...,0x10)` with
  bb_lazy@0x00, bb@0x08; brigade ring head next@0x08 / prev@0x10 (sentinel at
  `&brigade+0x08`). Modeled with `#[repr(C)]` and `_pad` fillers so offsets are
  faithful; only touched fields are named.
- **Integer widths/signedness**: `ap_rwrite`'s `nbyte` is a signed `int`
  (`c_int` = i32). The binary sign-extends it with `(long)param_2` before
  passing it as the byte count; `buffer_output`'s length param is a signed
  `long` (i64) that is then consumed as an unsigned `apr_size_t`. Reproduced as
  `nbyte as i64` (sign extension) and `nbytes as u64` (bit-identical reinterpret
  to apr_size_t) at the APR call sites. Return value of `ap_rwrite` on success
  is the original `nbyte` (possibly negative), faithfully preserved.
- **Control flow**: aborted check; `nbytes == 0` early-out; filter-chain walk
  with the `goto LAB_00140f06` fall-through to install the filter; the
  `cur != f` vs `cur == f` branch in `buffer_output`; APR_RING insert-tail
  splice; lazy brigade creation. All match the decompilation 1:1.

## Memory-safety defect: what happens in Rust
The unsafe operation is the **signed→unsigned length conversion**: a negative
`nbyte` (signed 32-bit) is sign-extended and reinterpreted as a huge
`apr_size_t`, which the real APR (`apr_bucket_transient_create` /
`apr_brigade_write`) would use as a copy length — an out-of-bounds read of the
caller's buffer.

**Neutralized? — UNCLEAR (not neutralized by this port).**
- The dangerous value is **reproduced faithfully**: Rust's `as` casts
  (`nbyte as i64`, `nbytes as u64`) wrap exactly like C, so the same enormous
  length reaches the APR boundary. Rust's typed/safe integers do **not**
  prevent this — `as` is a non-panicking, defined wrap.
- The actual memory-unsafe *copy* lives inside APR (`apr_brigade_write` /
  bucket data handling), which is **out of translation scope and stubbed**.
  This slice therefore neither performs nor neutralizes the OOB access; it only
  carries the tainted length to the library edge. A faithful conclusion
  requires the APR brigade implementation, which was deliberately not
  translated.

## `unsafe` blocks and why
The three translated functions are each `unsafe fn` and the stubs use `unsafe`
because the recovered behavior is raw-pointer manipulation of C/APR-owned
memory that has no safe-Rust equivalent preserving the exact layout/aliasing:
- `ap_rwrite`/`buffer_output`/`old_write_setup`: dereference `request_rec`,
  `conn_rec`, `ap_filter_t`, context and brigade pointers by offset.
- `buffer_output`: the APR_RING insert-tail splice writes through
  `bb->list_prev` into the previous node's `next` field — intrinsically raw
  doubly-linked-ring surgery.
- stubs: `alloc_zeroed` and pointer initialization.
No `unsafe` was introduced *to recreate the bug*; it is required by the genuine
pointer-based data flow.

## Assumptions, uncertainties, differences from Ghidra output
- Field *semantics* (e.g. offset 0x1a8 = `output_filters`, 0x9c = `aborted`)
  are inferred from APR/httpd conventions consistent with the arithmetic; names
  are labels, offsets are the ground truth.
- `ap_old_write_func` is used only as an identity compared against `f->frec`;
  modeled as a sentinel address (its real nature — filter-record vs handler —
  is irrelevant to the slice's behavior).
- The `ap_pass_brigade` argument is `r->output_filters` (`param_1[0x35]`), and
  the `apr_brigade_write` context arg is `f->next` (`*(lVar2+0x10)`), both
  preserved as decompiled.
- Stubs return `APR_SUCCESS` (0); the harness exercises only the non-aborted
  "filter is current" write path and the aborted path. Other branches compile
  and are reachable but not driven by the harness.
- The port is a self-contained slice, **not** a working httpd; completeness is
  limited to the target + its two helpers as stated above.

# BugSpray Q2 (Apache, Case 1) — Translation notes

**Test identifier:** apache2-2.4.29-ap_rwrite
**Target:** `ap_rwrite` @ 0x00142a80 (exported dynamic symbol) in usr/sbin/apache2 (Debian 2.4.29-2, amd64, ELF64 PIE, image base 0x100000).
**Source of truth:** GhidraMCP 7.0.0 native decompilation (`../ghidra/decompiled.c`). No original source, CVE table, or advisory was consulted.

## Translation approach
`ap_rwrite` is a thin public wrapper. Working outward from its decompilation I pulled in the minimal closure needed for it to be coherent and compilable, translated the application-defined, in-binary functions faithfully, stubbed the two larger in-binary Apache callees whose downstream behaviour is out of scope, and modeled the APR/libaprutil imports (which have no body in this binary) with faithful Rust equivalents. The payload is carried as a raw pointer + signed `c_int` length at the public boundary to preserve the original ABI, width and signedness.

## Target function and closure (and why)
- **ap_rwrite** (target) — reads `r->connection->aborted`; if clear, calls `buffer_output(r, buf, (long)nbyte)`; returns `nbyte` on success, else `-1`.
- **FUN_00140d00 = buffer_output** — the real worker; it is the function `ap_rwrite` exists to call, so it must be translated.
- **FUN_00140c60 = get_old_write_filter** — called by buffer_output to find/install the `OLD_WRITE` output filter; small and application-defined, so translated faithfully.
- **ap_pass_brigade** @ 0x0013ee70 — in-binary, but its body ends in an unrecovered indirect jumptable into the downstream filter chain (out of scope). Translated as a faithful **stub** (success dispatch; `-100` on null filter, matching the decompiled early return).
- **ap_add_output_filter** @ 0x0013ec60 — in-binary thunk to `FUN_0013e6e0` (filter-insertion machinery, out of scope). **Stub** that inserts the OLD_WRITE filter at the head of `r->output_filters`, which is the only effect buffer_output/get_old_write_filter depend on.
- **apr_brigade_create / apr_brigade_write / apr_bucket_transient_create / apr_brigade_cleanup / apr_palloc** — EXTERNAL imports (libapr-1 / libaprutil-1); no body in this binary (`decompile_failed: "Cannot marshal address space: EXTERNAL"`). Modeled with well-known APR semantics, **not** translated. `apr_palloc`'s role (allocating the zeroed 16-byte ctx) is folded into the Rust `OldWriteCtx::default()`.

Not included: the transitive closures of the APR routines and of `ap_pass_brigade`/`ap_add_output_filter`, the full `request_rec`/`conn_rec`/`ap_filter_t` definitions, and unrelated server functions — all out of scope.

## How key quantities were recovered
Everything comes from the decompiled pointer arithmetic (8-byte word indexing on a 64-bit target):
- `ap_rwrite(param_1=buf, param_2=nbyte:int, param_3=r)`; call order `FUN_00140d00(r, buf, (long)nbyte)` fixes buffer_output's parameters as `(r, buf, len)`.
- `request_rec`: `+0x00` pool (`*param_1`), `+0x08` connection (`param_1[1]`), `+0x1a8` output_filters (`param_1[0x35]`).
- `conn_rec`: `+0x80` bucket_alloc, `+0x9c` `aborted` (the `int` tested by ap_rwrite — a 4-byte compare `== 0`).
- `ap_filter_t`: `+0x00` frec (compared to global `ap_old_write_func`), `+0x08` ctx, `+0x10` next (also passed as the flush ctx to `apr_brigade_write`).
- OLD_WRITE `ctx` (apr_palloc of `0x10`, zeroed): `+0x00` lazily-created "fast path" brigade (`*plVar2`), `+0x08` the brigade created in get_old_write_filter (`plVar2[1]`).
- **Integer widths/signedness:** `nbyte` is a 32-bit `int`; the call site sign-extends it with `(long)param_2`. Rust preserves this as `c_int` and `nbyte as i64 as usize`. The return value is the `int` `nbyte`. The length test in buffer_output is `param_3 != 0` on the 64-bit length. No fixed-size stack buffers exist in this slice; the "buffer size" is the caller-supplied `len`, kept exactly.
- **Control flow:** both buffer_output paths are reproduced — the `r->output_filters == f` fast path (`apr_brigade_write` into the lazily-created brigade) and the slow path (transient bucket → `APR_BRIGADE_INSERT_TAIL` → `ap_pass_brigade` → `apr_brigade_cleanup`). The brigade ring-insertion (`*plVar7 = bb+8; plVar7[1] = *(bb+0x10); **(bb+0x10)=plVar7; *(bb+0x10)=plVar7`) is the APR_RING tail-insert; it is modeled as `Vec::push` onto the brigade, preserving the observable "append one bucket to the tail".

## Memory-unsafe operation(s) and their fate in Rust
The memory-unsafety associated with this slice is a **signed-to-unsigned length conversion**: `ap_rwrite` takes a signed 32-bit `nbyte` and the decompilation sign-extends it (`(long)param_2`) before it becomes the `apr_size_t` length consumed by libaprutil's brigade write (ultimately a `memcpy`). A negative `nbyte` becomes an enormous `size_t`, which in the original C would drive an out-of-bounds read. Secondary unsafety is the pervasive untyped pointer/offset arithmetic (`*(long*)(x+off)`) through `request_rec`/`conn_rec`/`ap_filter_t`.

In the Rust port:
- **Pointer/offset chases are neutralized.** Every `*(T*)(base+off)` becomes a typed field access on a real struct (`ConnRec::aborted`, `RequestRec::output_filters`, `Filter::next`, `OldWriteCtx::bb_main`, …). There is no raw offset arithmetic, so type-confusion / wild-pointer reads from this slice cannot occur.
- **The length over-read is pushed to the (external, modeled) APR boundary.** The three translated functions never index a buffer themselves; they only forward `(ptr, len)`. The single place caller memory is actually read is `apr_brigade_write`'s `unsafe { std::slice::from_raw_parts(data, len) }`, which models libaprutil's `memcpy`. The `(long)nbyte` sign-extension is reproduced faithfully (`nbyte as i64 as usize`) and is **not** removed by Rust's `as` cast — a straight transliteration would carry the same wrap into that one `unsafe` read.
- **Net verdict: yes, neutralized at the function level**, with one nuance recorded honestly: all unsafety intrinsic to the *translated* functions is gone (safe typed accesses, bounds-checked containers); the only residual raw read is the single documented `unsafe` block that stands in for *external* APR code, where a hostile length would still matter. Expressing the payload as a `&[u8]` slice instead of `ptr+int` would remove even that, because a slice carries its own valid length and a negative count cannot be forged without `unsafe`; that was deliberately *not* done so the original signed-int boundary stays visible for the experiment.

## `unsafe` blocks
Exactly one, in `apr_brigade_write`:
```rust
let bytes = unsafe { std::slice::from_raw_parts(data, len) };
```
Necessary because the translated boundary preserves the C `(ptr, len)` representation and this models APR's memcpy of the caller buffer into a bucket. It is the only site that dereferences caller memory. The harness only supplies valid `(ptr, len)` pairs, so no over-read/DoS is performed. No `unsafe` was used to *reproduce* a defect.

## Assumptions, uncertainties, omissions, differences from the decompilation
- **Debug symbols NOT loaded.** The Debian dbgsym file matching this binary exists on disk, but no GhidraMCP operation attaches external DWARF to an already-imported stripped program. Names came from the ELF dynamic symbol table; the two static helpers kept `FUN_<addr>` names. This did not impede the scoped translation. `ap_old_write_func` is treated as an opaque frec identity (sentinel constant); its concrete value is irrelevant to the control flow.
- **Filter chain / ring structures are modeled, not bit-faithful.** `Rc<RefCell<...>>` models the filter chain and APR_RING insertion is modeled as `Vec::push`; observable effects (which brigade grows, filter reuse on a second write, cleanup after pass) are preserved, but the exact in-memory ring layout is not reproduced.
- **`ap_pass_brigade` / `ap_add_output_filter` are stubs** for the out-of-scope downstream filter machinery (see above); `ap_pass_brigade`'s EOS-scan/indirect-dispatch is reduced to a success return.
- **Two brigades in `ctx`.** The decompilation shows the fast path using `ctx[0]` (lazy) while get_old_write_filter populates `ctx[8]`; this asymmetry is reproduced exactly (`bb_fast` vs `bb_main`) rather than "corrected".
- This is a scoped slice: it is **not** a working httpd and makes no claim of completeness beyond the listed closure.

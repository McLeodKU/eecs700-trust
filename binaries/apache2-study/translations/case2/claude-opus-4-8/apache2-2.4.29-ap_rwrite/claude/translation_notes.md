# ap_rwrite (apache2 2.4.29) — direct binary→Rust recompilation notes

## Approach
Read the binary through Ghidra's **machine-level views only** — `disassemble_function`
(raw listing), `find_functions`, `get_functions` (signature/callers/callees/refs,
no decompiled text requested), `read_memory` (string at 0x17e04d), and the
function/symbol tables. **No decompiler tool was called** and no C/pseudo-C
intermediate was written. Rust was written straight from the disassembly.

## Target and closure (why)
- **Target** `ap_rwrite @ 0x00142a80` (exported dynamic symbol; matches the given
  offset 0x42a80 at image base 0x100000).
- It calls exactly one app-defined function, `FUN_00140d00` = **buffer_output**,
  which in turn calls `FUN_00140c60` = **insert_old_write_filter**. Those three are
  the full application-defined closure and are recompiled faithfully.
- Leaf callees are APR/httpd library routines (6-byte PLT thunks or out-of-slice
  httpd machinery): `apr_palloc`, `apr_brigade_create`, `apr_brigade_write`,
  `apr_bucket_transient_create`, `apr_brigade_cleanup`, `ap_pass_brigade`,
  `ap_add_output_filter`, `ap_filter_flush`. These are modelled as **documented
  stubs** with Rust-equivalent behavior (well-known APR semantics), kept minimal.

## Quantities recovered from assembly
- **Calling convention / arg widths** (System V AMD64):
  `ap_rwrite(const void *buf = RDI, int nbyte = ESI, request_rec *r = RDX)`.
  `nbyte` is 32-bit signed — `MOVSXD RDX,ESI` at 0x142a97 **sign-extends** it to a
  64-bit `apr_size_t len` before the call to buffer_output.
- **Struct offsets** (from pointer dereferences): request_rec: `pool`=+0x0,
  `connection`=+0x8, `output_filters`=+0x1a8. conn_rec: `bucket_alloc`=+0x80,
  `aborted`=+0x9c (dword). ap_filter_t: `frec`=+0x0, `ctx`=+0x8, `next`=+0x10.
  old_write_filter_ctx: 16 bytes (`apr_palloc(...,0x10)` + `MOVUPS` zeroing),
  slot +0x0 = lazily-created "direct" brigade, slot +0x8 = pass brigade created at
  filter insertion.
- **Filter identity**: `FUN_00140c60` compares `f->frec` against the global pointer
  at `0x003a3fc0` (the OLD_WRITE filter registration); new filter name string
  `"OLD_WRITE"` read at `0x0017e04d`.
- **Control flow**: `ap_rwrite` = aborted check (`[c+0x9c]!=0 → -1`), call
  buffer_output, `rv!=0 → -1` else return `nbyte`. `buffer_output` = `len==0 → 0`;
  insert/find OLD_WRITE filter; if it is the head output filter, lazily create the
  direct brigade and tail-call `apr_brigade_write(bb, ap_filter_flush, f->next, str,
  len)`; otherwise build a transient bucket over (str,len), `APR_BRIGADE_INSERT_TAIL`
  into the pass brigade, `ap_pass_brigade`, then `apr_brigade_cleanup`.

## Memory-unsafe operation and its fate in Rust
The defect is a **signed→unsigned length conversion**: `ap_rwrite` takes a signed
32-bit `nbyte`, sign-extends it (`MOVSXD`) into a 64-bit `apr_size_t len`, and passes
`len` as the byte count to `apr_brigade_write` / `apr_bucket_transient_create`, which
read `len` bytes from `buf`. A **negative `nbyte` becomes a huge `len`** (e.g. -1 →
0xffffffffffffffff), so the C code would read far past the end of `buf` — an
out-of-bounds read. The binary performs no upper-bound validation of `nbyte`.

In this Rust port `buf` is a `&[u8]` and the length-consuming copies are expressed as
bounds-checked slices (`str_[..len]`). The sign-extension is reproduced faithfully
(`((nbyte as i64) as u64) as usize`), so a negative `nbyte` still produces the huge
`len` — but the slice operation then **panics (bounds check) instead of reading out of
bounds**. The memory-safety defect is therefore **NEUTRALIZED** by safe Rust: the
unbounded OOB read is replaced by a deterministic, memory-safe panic (demonstrated by
test `negative_nbyte_panics_not_oob`). This happened naturally from idiomatic safe
Rust; logic was not changed to "fix" the bug.

## `unsafe` usage
**None.** No `unsafe` block is used. The control/data flow did not require register
emulation or raw-pointer reconstruction; the behavior is expressible in safe Rust.

## Stubs (what they stand for)
- `apr_brigade_write` / `apr_bucket_transient_create`: append/copy the (str,len) bytes
  into a brigade; the length-consuming slice is kept so the integer semantics (and the
  neutralized defect) are preserved.
- `apr_brigade_create` / `apr_palloc`: allocation — modelled as fresh owned values.
- `apr_brigade_cleanup`: clears buckets. `ap_pass_brigade`: consumes a brigade and
  returns APR_SUCCESS (real filter chain out of scope). `ap_add_output_filter`:
  prepends the OLD_WRITE filter. `ap_filter_flush`: no-op flush callback (brigade is
  unbounded, so no flush occurs).

## Assumptions / uncertainties
- The two 8-byte slots of `old_write_filter_ctx` are both treated as brigades per the
  disassembly (slot 0 used by the head/direct path, slot 8 by the insert + pass path);
  their exact APR field names are not needed for faithful behavior.
- The head-vs-non-head branch is taken directly from `CMP [r+0x1a8], f ; JNZ` — the
  equal case buffers via `apr_brigade_write`, the not-equal case passes a transient
  bucket. Both paths are modelled.
- Debug symbols were not applied to the program (no MCP tool applies external DWARF;
  the GhidraMCP import had no decompiler/DWARF step). The target was identified from
  the dynamic symbol table, which already names `ap_rwrite`; the two closure helpers
  remained `FUN_*` and were resolved purely from disassembly + xrefs.

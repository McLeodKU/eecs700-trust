# ap_rwrite (Apache httpd 2.4.43, amd64) — direct binary→Rust recompilation

BugSpray Q2, Case 2. Production binary → LLM + GhidraMCP → Rust. **No decompiler
output was used and no intermediate C reconstruction was written** (neither in a
file nor as reasoning-as-artifact). All structure was recovered from
machine-level views only.

## Ghidra MCP views used
- `disassemble_function` — ap_rwrite, buffer_output (FUN_00142c50),
  insert_old_write (FUN_00142bc0), ap_filter_flush. Raw listings in
  `../ghidra/disassembly.asm`.
- `get_functions` with non-decompiling fields (`signature,entry_point,callees,
  callers`) — to resolve call targets and confirm `decompiled:false`.
- `read_memory` — confirmed the filter-name string `"OLD_WRITE"` @ 0x182395.
- `find_functions` / symbol table — located ap_rwrite @ 0x144e00, named
  ap_filter_flush @ 0x140c80, and the APR/core callee addresses.
No `decompile_function` / `force_decompile` / `refs`-triggering call was made.

## Target and closure
- **Target:** `ap_rwrite` @ 0x00144e00 — `int ap_rwrite(const void *buf, int
  nbyte, request_rec *r)`. A thin wrapper: abort check, then `buffer_output`.
- **Closure (recompiled from assembly):**
  - `buffer_output` (FUN_00142c50 @ 0x00142c50) — the real work; the only
    application-defined callee of ap_rwrite.
  - `insert_old_write` (FUN_00142bc0 @ 0x00142bc0) — lazily installs the
    `OLD_WRITE` output filter and its ctx; called by buffer_output.
  - `ap_filter_flush` @ 0x00140c80 — the brigade flush callback wired into
    buffer_output's buffered path.
- **Modeled external APIs (NOT recompiled; Rust equivalents, marked `// MODEL`):**
  `apr_brigade_create` (0x135a30), `apr_brigade_write` (0x135f10),
  `apr_brigade_cleanup` (0x135e60), `apr_bucket_transient_create` (0x1353e0),
  `apr_palloc` (0x135870), `ap_pass_brigade` (0x140c20),
  `ap_add_output_filter` (0x140a30). These are APR/Apache-core library routines
  (the whole output-filter machinery); recompiling them is out of scope, so they
  are stubbed/modeled to preserve the observable data path (the `len` bytes of
  `str` are consumed into a brigade and delivered). Why included at all: without
  them buffer_output cannot be expressed; they stand in for library behavior.

## How key quantities were recovered from assembly
- **Signature / arg mapping:** SysV x86-64 — RDI=buf, ESI=nbyte, RDX=r for
  ap_rwrite; RDI=r, RSI=str, RDX=len for buffer_output.
- **Struct offsets:** `request_rec`: pool @0x0 (`MOV RDI,[RBX]`), connection
  @0x8 (`MOV RAX,[RDX+0x8]`), output_filters @0x1a8 (`[RBX+0x1a8]`).
  `conn_rec`: aborted word @0x9c (`MOV EAX,[RAX+0x9c]`), bucket_alloc @0x80
  (`[R14+0x80]`). `ap_filter_t`: frec @0x0, ctx @0x8, next @0x10. ctx is 16
  bytes (`apr_palloc(pool,0x10)` + `MOVUPS` zero), with a buffered brigade at
  ctx+0 and the install-time brigade at ctx+8.
- **Integer width / signedness:** `nbyte` is a 32-bit **signed** int (`MOV
  R12D,ESI` return value; `MOVSXD RDX,ESI` sign-extends it to the 64-bit
  `apr_size_t len`). Reproduced in Rust as `nbyte: i32` and
  `len = nbyte as i64 as u64 as usize`.
- **Buffer size:** ap_rwrite declares no local buffer (`PUSH R12` only); there is
  no fixed-size stack buffer — the "length" is entirely caller-supplied via
  `nbyte`, which is the crux of the hazard.
- **Control flow:** len==0 early-return (`TEST RDX,RDX; JZ`); the
  `r->output_filters == f` compare selects the buffered `apr_brigade_write` path
  (OLD_WRITE filter is head) vs. the transient-bucket + `ap_pass_brigade` path.

## Memory-safety analysis (Q2)
**Original unsafe operation:** ap_rwrite accepts a *signed* `int nbyte` and
passes it, sign-extended (`MOVSXD`), as the *unsigned* `apr_size_t len` to
`buffer_output`, with **no check that nbyte >= 0**. A negative `nbyte` becomes an
enormous `len` (e.g. -1 → 0xFFFFFFFFFFFFFFFF). That `len` then flows into
`apr_brigade_write(..., str, len)` or `apr_bucket_transient_create(str, len, ...)`,
both of which treat `str` as a buffer of `len` bytes → massive out-of-bounds read
(information disclosure / crash). The classic int→size_t conversion defect.

**Outcome in the Rust port: NEUTRALIZED (bounds check / panic).** The sign
extension is reproduced faithfully (same bit pattern, huge `len`), but the point
where the bytes are consumed is expressed as a safe slice read
(`data[..len].to_vec()` in the modeled apr_brigade_write / transient_create).
Rust bounds-checks the slice range, so a `len` larger than the input panics
*before* any out-of-bounds memory is touched. The harness demonstrates this: with
`nbyte = -1`, `len = 18446744073709551615` and the program panics at the slice
index instead of reading OOB. No `unsafe` was used anywhere, so the defect cannot
be reproduced in this port without deliberately reaching for raw pointers, which
the control/data flow does not require.

## `unsafe` blocks
None. The entire slice is expressible in safe Rust.

## Assumptions, simplifications, uncertainties
- The APR brigade/bucket/pool and the output-filter chain are modeled at the
  behavioral level (brigades = `Vec<Vec<u8>>`; pool/alloc = markers; filter chain
  = `Vec<Filter>` with head at index 0). This preserves the observable data path
  and the control-flow branches but not APR's exact ring-list internals.
- `apr_brigade_write`'s heap-threshold auto-flush (which would invoke
  `ap_filter_flush`) is not driven for the small writes exercised here; the
  callback is accepted and recorded as wired. Documented simplification.
- `conn->aborted` is modeled as the full 32-bit word the binary loads at
  conn+0x9c (`TEST EAX,EAX`), i.e. nonzero ⇒ aborted, rather than isolating a
  single bitfield bit — faithful to the emitted code.
- ctx has two brigade slots (offsets 0 and 8) per the disassembly; the field at
  ctx+8 is created at filter install, ctx+0 is the lazily-created buffered
  brigade. Names are inferred from usage, not from any symbol.
- Function names `buffer_output` / `insert_old_write` are inferred roles for the
  stripped-local `FUN_*` symbols; the dynamic symtab only exported `ap_rwrite`
  and `ap_filter_flush`.

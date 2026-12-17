# ap_rwrite — Rust recompilation notes (BugSpray Q2, Apache Case 2)

Target: `ap_rwrite`, apache2 2.4.37 (`/usr/sbin/apache2`), loaded addr `0x00144430`
(file offset `0x44430`), x86-64 ELF shared object.

## Approach
Direct binary → Rust. All program understanding came from Ghidra MCP
**non-decompiler** views only: `disassemble_function`, `find_functions`,
`get_functions` (fields `signature/callees/parameters/entry_point`, which do
not invoke the decompiler), and `get_program_options`. **No decompiler tool was
called and no intermediate C/pseudo-C was written** — neither in a file nor as a
reasoning artifact.

## Target + closure
- **Target:** `ap_rwrite` (18 instructions).
- **Closure (1 fn):** `FUN_00142470` = the static helper `buffer_output`, the
  only application-defined function `ap_rwrite` calls (`CALL 0x00142470`).
  It is 218 bytes and drives the full APR bucket-brigade / output-filter
  subsystem (`ap_pass_brigade`, `apr_brigade_create/write/cleanup`,
  `apr_bucket_transient_create`, plus static `FUN_001423d0` which fetches/creates
  the per-request filter context). Recompiling that closure is far out of scope,
  so `buffer_output` is implemented as a **faithful stub** preserving the
  contract the target depends on. `FUN_001423d0` is recorded in
  `ghidra/disassembly.asm` as supporting evidence but is not independently
  recompiled (it lives inside the stubbed `buffer_output`).

Everything else (`request_rec`, `conn_rec`) is a modeled data structure, not a
function.

## Recovered facts (from assembly)
- Signature `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`, SysV
  AMD64: RDI=buf, ESI=nbyte, RDX=r.
- `MOV RAX,[RDX+0x8]` → `r->connection` at **request_rec + 0x8**.
- `MOV EAX,[RAX+0x9c]` → `conn->aborted` read as a **32-bit dword** at
  **conn_rec + 0x9c**; `TEST EAX,EAX; JNZ` ⇒ nonzero means aborted → return −1.
- Call to `buffer_output(r, buf, len)`: RDI=r, RSI=buf, and
  `MOVSXD RDX,ESI` sign-extends the 32-bit `nbyte` into the 64-bit length arg.
  `len` is thus **apr_size_t = u64** (LP64).
- Return value: `nbyte` is saved in EBX (`MOV EBX,ESI`) and returned on success;
  the error path (`MOV EBX,0xffffffff`) returns **−1** for either aborted conn or
  nonzero `buffer_output` status.
- `buffer_output` prologue `TEST RDX,RDX; JZ` → **only** `len == 0` is checked
  (returns 0, the XOR-zeroed EBP); negativity/size of `len` is never validated.
- No stack buffers are allocated in `ap_rwrite` (`SUB RSP` only in callees); there
  are no fixed-size on-stack arrays to size.

## Integer widths / signedness
`nbyte` kept as `i32`; `len` as `u64` (apr_size_t). `nbyte as apr_size_t`
reproduces `MOVSXD` exactly (Rust `as` sign-extends an i32 source before
reinterpreting as u64), so `-1` → `0xFFFF_FFFF_FFFF_FFFF`, matching the binary.

## Memory-unsafe operation and what happens in Rust
- **Original defect vector:** a signed length is sign-extended and passed as an
  unsigned 64-bit `apr_size_t` with no bounds/negativity check; the downstream
  write path (`apr_brigade_write`) then reads `len` bytes from `buf`. A negative
  `nbyte` becomes an enormous length and yields an **out-of-bounds read** of the
  caller's buffer. (The server relies on callers always passing a sane
  non-negative `nbyte`; nothing in `ap_rwrite`/`buffer_output` enforces it.)
- **In the Rust port:** `buf` is a real `&[u8]` carrying its true length, and the
  stub's write is `&buf[..len as usize]`, a **bounds-checked** slice. An oversized
  `len` (e.g. from `nbyte = -1`) triggers a **panic** instead of reading past the
  buffer. The defect is therefore **neutralized** — converted from a silent OOB
  read into a safe, deterministic panic. The `len == 0` fast path and the
  signed→unsigned conversion itself are preserved faithfully; only the memory
  effect changes, as the prompt permits ("let it happen naturally").
- Mechanism of neutralization: typed length + slice bounds check (panic). No
  logic was altered to "fix" the bug.

## `unsafe`
None. The entire port is safe Rust (the fat-pointer slice removes the need to
reconstruct a raw pointer + length), so no `unsafe` block was required.

## Stubs
- `buffer_output` (FUN_00142470): faithful stub. Contract preserved — args
  `(r, buf, len:apr_size_t)`, returns `apr_status_t` (0 = APR_SUCCESS), only
  short-circuits on `len == 0`, otherwise consumes `len` bytes of `buf` into
  `conn_rec.output` (a stand-in sink for the brigade→`ap_pass_brigade` output
  path). It does **not** reimplement the brigade/filter machinery.

## Assumptions / uncertainties
- `conn_rec.output: Vec<u8>` is a modeling convenience for the eventual network
  output; the real sink is the output-filter chain. It exists only to make the
  byte flow observable and testable.
- request_rec/conn_rec are modeled as owned (connection by value) for a
  self-contained, safe crate; the binary uses pointers. This does not affect the
  observed control/data flow of `ap_rwrite`.
- Field names (`connection`, `aborted`) are inferred from well-known Apache
  layout at the observed offsets (0x8, 0x9c); the offsets themselves are read
  directly from the disassembly and are authoritative.
- Debian dbgsym was present on disk but could not be applied via GhidraMCP (no
  DWARF-apply tool); identification used the exported dynamic symbol. This did
  not affect the target (named) but left the static callee as `FUN_00142470`.

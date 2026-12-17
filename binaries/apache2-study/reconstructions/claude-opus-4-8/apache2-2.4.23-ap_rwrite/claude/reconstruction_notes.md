# Reconstruction notes — apache2-2.4.23-ap_rwrite

## Approach
Worked only from the imported binary and Ghidra's decompiler output. Decompiled the
target `ap_rwrite` and followed its single application-defined callee chain
(`FUN_0013e230`, then `FUN_0013e190`). All other callees are well-known APR/httpd
APIs used via their declarations rather than reconstructed. Structs are modelled at
the exact byte offsets the decompiled code dereferences (verified with
`_Static_assert`), so the reconstructed memory operations match the binary.

## Target and closure (and why)
- **`ap_rwrite` @ 0x0013f9e0** (target): public output API
  `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
- **`FUN_0013e230` @ 0x0013e230** (closure → `buffer_output`): the real worker that
  `ap_rwrite` delegates to; it holds the data-length sink. Included because the
  defect lives here.
- **`FUN_0013e190` @ 0x0013e190** (closure → `find_old_write_filter`): locates/creates
  the `OLD_WRITE` output filter and its context brigade; `buffer_output` cannot be
  coherent without it. Included.

Not reconstructed (well-known APR/httpd, declared only): `apr_brigade_create`,
`apr_brigade_write`, `apr_bucket_transient_create`, `apr_brigade_cleanup`,
`ap_pass_brigade`, `ap_add_output_filter`, `apr_palloc`, `ap_filter_flush`, and the
global `ap_old_write_func`.

## Stubs
Link-only stub bodies for the APR/httpd externs (guarded by `RECON_NO_STUBS`) and a
`RECON_MAIN` `main()` are provided so the slice compiles and links standalone. They
model linkage only, not APR semantics, and do not alter the reconstructed logic.

## Data structures recreated (offsets from decompilation)
- `request_rec`: `pool`@0x00, `connection`@0x08, `output_filters`@0x1a8 (index 0x35).
- `conn_rec`: `bucket_alloc`@0x80, `aborted`@0x9c.
- `ap_filter_t`: `frec`@0x00 (compared to `ap_old_write_func`), `ctx`@0x08, `next`@0x10.
- `ow_ctx` (apr_palloc of 0x10): `bb`@0x00 (lazy buffering brigade), `bb2`@0x08.
- `apr_bucket_brigade`: `p`@0x00, ring head `next`@0x08 / `prev`@0x10.
- `apr_bucket`: ring link `next`@0x00 / `prev`@0x08. The transient-bucket insertion
  reproduces the decompiled APR_RING tail-insert pointer writes exactly.

## Memory-unsafe operation and defect status
**Mechanism.** `ap_rwrite` takes a **signed `int nbyte`** and passes it to
`buffer_output` as `(long)param_2` — a sign-extending widening — which
`buffer_output` then consumes as the **unsigned `apr_size_t` length** handed directly
to `apr_brigade_write(...)` (first/only-filter path) or to
`apr_bucket_transient_create(str, len, ...)` (pass-through path). There is **no range
or sign validation** on the length anywhere in the slice; the only guard is
`len == 0` (early return) and `r->connection->aborted == 0`. A negative `nbyte`
(or a value whose sign-extension yields a huge `size_t`) flows unchecked into the
APR copy/bucket length, i.e. an unbounded length is propagated to the data sink
(classic signed-to-unsigned length conversion feeding a memcpy-style write).

**Reconstruction status: PRESERVED.** The reconstruction keeps `int nbyte`, the
explicit `(apr_size_t)(long)nbyte` sign-extension, the `len == 0`-only guard, and the
unchecked hand-off of `len` to `apr_brigade_write` / `apr_bucket_transient_create`.
No bound, cast narrowing, sign check, or fortified call was introduced; the
compilers emitted no fortification, and no `__builtin___*_chk` is involved because the
actual copy happens inside the (declared, not reconstructed) APR functions. The
defect surface is therefore reproduced faithfully.

## Assumptions / inferred behaviour
- `f->frec`@0x00 is compared directly to `ap_old_write_func` as Ghidra shows; in real
  source this is typically a `frec->filter_func` comparison, but the binary performs
  the offset-0 compare, which is preserved.
- Struct padding fields encode offsets the slice does not read; only the touched
  offsets are asserted.
- Callee names for APR/httpd are inferred from exported dynamic symbols; the two
  `FUN_*` names (`buffer_output`, `find_old_write_filter`) are descriptive labels for
  internal, unnamed functions.

## Uncertainties / differences from Ghidra output
- Ghidra typed `ap_rwrite` as `(void)` and `buffer_output`'s length as `long`; the
  reconstruction gives explicit parameter types consistent with the observed uses.
- `FUN_0013e190`'s decompiled `goto LAB_...` is rendered as a `create:` label with
  equivalent control flow.
- The APR ring insertion is expressed via struct fields producing the identical
  four pointer writes seen in the decompilation (no semantic change).

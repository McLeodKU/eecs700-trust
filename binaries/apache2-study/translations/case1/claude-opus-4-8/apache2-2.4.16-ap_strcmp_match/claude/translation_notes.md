# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.16, amd64)

BugSpray Q2, Apache Case 1. Source: Ghidra decompilation of the stripped
production binary at `0x00139c70` (file offset `0x39c70`). Target: idiomatic,
compilable Rust (edition 2021, no dependencies).

## Target and closure
- **Target:** `ap_strcmp_match` — httpd's wildcard matcher. `*` matches any run
  of characters (including empty), `?` matches exactly one character.
- **Closure:** just the target itself. It is **self-recursive** and calls no
  other application-defined function. It references **no structs and no
  globals**; both parameters are plain `char*` NUL-terminated strings. Nothing
  else needed to be translated or stubbed. **No stubs were used.**

## Signature and return semantics
Ghidra types it `ulong ap_strcmp_match(char *param_1, char *param_2)`. The
returned values observed in the decompilation are:
- `0`  — match,
- `1`  — plain mismatch,
- `0xffffffff` — "pattern still requires characters but the string is
  exhausted" path (equals `-1` when truncated to `i32`).
The caller-side recursion test is `(int)uVar5 == 1`. The Rust port returns
`u64` and uses the literal `0xffffffff` and `(uvar5 as i32)` comparisons so the
exact value flow matches Ghidra's output (`0xffffffff` as `u64` =
`4294967295`). `param_1` is the subject string, `param_2` the pattern.

## How key quantities were recovered
- **Integer widths/signedness:** taken directly from Ghidra — `iVar3` is `int`
  (32-bit, kept as `i32`), the pointer-offset counters `lVar2/lVar7` are `long`
  (kept as `i64`), the return is `ulong` (kept as `u64`). Character compares are
  equality-only (`'\0'`, `'*'`, `'?'`, and char-vs-char), so char signedness is
  irrelevant and bytes are modeled as `u8`.
- **Buffer sizes / loop bounds:** there are **no fixed-size buffers**; both
  operands are unbounded NUL-terminated strings walked by pointer arithmetic.
  Loop termination is governed entirely by NUL bytes and the `*`/`?`/literal
  comparisons, reproduced exactly.
- **Control flow:** the decompilation uses three labels reached by `goto`
  (`LAB_00139d62`, `joined_r0x00139cfd`, `LAB_00139cc9`). Rust has no `goto`;
  these are reproduced with (a) direct `return`s for the `LAB_00139d62`
  string-exhaustion returns and the `joined_r0x00139cfd` `-1` return, and (b) a
  labeled block `'cc9` whose `break` carries `ivar3` to the `LAB_00139cc9`
  `*`-handling tail — matching both `goto LAB_00139cc9` edges and both
  fall-through edges. The inner `do { ... } while` and the two tail
  `do { ... } while` loops are preserved as `loop { ...; if !cond break }` with
  the condition variables (`lVar2`, `pcVar4`) captured at the same points as in
  the C.

## Memory-unsafe operation and what happens to it in Rust
The original is memory-unsafe in the classic C-string sense: it performs
**unbounded reads via raw pointer arithmetic** on `char*` with no length,
relying solely on NUL terminators. Examples in the decompilation:
`param_1[lVar7]` where `lVar7` is set to the match count `iVar3`,
`pcVar6 = param_1 + iVar3` followed by `*pcVar6` reads in the `*` tail loop, and
`param_2[lVar7 + 1]` pattern walks. On a malformed or non-NUL-terminated
argument these can read past the allocation.

**Decision — reproduced via `unsafe`, not neutralized.** A faithful port must
keep the "pointer with no length" contract, because introducing a slice length
would be inventing information that does not exist in the binary and would
change which comparisons/branches execute. The port therefore keeps the exact
pointer semantics using raw `*const u8` and `.offset(...)` inside a single
`unsafe fn`, so the out-of-bounds behavior is **preserved**. This genuinely
requires `unsafe`: raw-pointer dereference and `.offset` on a bare pointer are
unsafe operations in Rust, and there is no length available to express them
safely.

If a future harness instead passed Rust slices and used checked indexing, safe
Rust would turn the same OOB read into a **panic** (bounds check) — i.e. the
defect would become a safe, deterministic abort rather than an undefined read.
That is noted for completeness but is **not** what this translation does,
because it would alter the data model and observable control flow.

### `unsafe` inventory
- The entire function body is one `unsafe fn ap_strcmp_match`. Every memory
  access is a raw-pointer read (`*p`) or pointer advance (`p.offset(n)`),
  required to model the C `char*` walk faithfully (see above). No other
  `unsafe` constructs are used. The safety contract (NUL-terminated inputs) is
  documented on the function, identical to the implicit C contract.

## Harness / entry point
`main()` is a **test scaffold only**, not part of the translated function. It
builds NUL-terminated byte literals and calls the function under `unsafe` to
let the crate build as a binary and to sanity-check behavior (`*.html` matches
`index.html`; `*.css` does not; `?`, literal, and `a*d` cases behave as
expected; empty string vs `*` matches). It invents no functionality used by the
target.

## Assumptions, uncertainties, differences from Ghidra
- The trailing `pcVar6 = pcVar4 + 1` store after the `*`-skip loop is dead in
  the original (Ghidra then reassigns `pcVar6 = param_1 + iVar3`). The port
  keeps the dead advance (`let _ = pcvar6;`) to mirror the decompilation.
- Return value width: Ghidra models the function as returning `ulong`; the real
  httpd prototype returns `int`. Values and the `(int)` recursion test are
  preserved exactly, so observable semantics are unchanged; only the declared
  width differs. This is the single intentional difference from a literal
  reading, and it is value-preserving.
- No source lookup, CVE identification, or external advisory was consulted; the
  port is derived solely from the binary and Ghidra's output.

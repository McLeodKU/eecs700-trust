# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.9, BugSpray Q2 Case 1)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x1397e0` (file offset `0x397e0`), exported
  symbol, recovered from the binary's symbol table.
- **Closure:** empty beyond the target itself. Ghidra's call graph shows the
  only callee is `ap_strcmp_match` (direct recursion at `0x13988a`). The
  function references **no application-defined helpers, no structs, and no
  globals** — it is pure pointer/char arithmetic over two `char*` arguments.
  So the translated slice is this single function.

## What the function does
Shell-style wildcard matcher. Signature recovered as
`int ap_strcmp_match(const char *str, const char *expected)` (RDI = `str`
= subject; RSI = `expected` = pattern). In `expected`, `'*'` matches any run of
characters and `'?'` matches any single character. Returns:
`0` = match, `1` = no match, `-1` = abort/error (subject exhausted while a
non-wildcard pattern tail remains). The binary returns these as `ulong`
(`0xffffffff` for `-1`); the port uses `c_int`, matching how the decompiler
casts to `(int)` for the `== 1` recursion test.

## Translation approach
Faithful, register-level translation of Ghidra's decompiler output. The Rust
variable names track Ghidra's (`param_1/param_2/c_var1/c_var4/l_var5/i_var7`,
`rest`≈`pcVar2`, `subj`≈`pcVar6`). The two `goto` targets in the decompilation
(`LAB_001398bb`, `joined_r0x0013986d`) were expressed as structured control
flow without changing semantics:
- `LAB_001398bb` (`return str[k] != 0`) appears at both of its reach sites as a
  direct `return`.
- `joined_r0x0013986d` (the `if (c_var1 != '*') return -1;` shared tail) is
  inlined into the two branches that jump to it.
The `do/while` that collapses a run of `'*'` is rendered as the equivalent
`while (*p == '*') p = p.offset(1)` — identical traversal (`pcVar2` lands on the
first non-`'*'` byte).

## How key quantities were recovered
- **Integer widths/signedness:** from the decompiler types and the x86-64
  registers — `i_var7` is `int`/32-bit (`R8D`), `l_var5` is `long`/64-bit
  (`RDX`), the running char reads are byte loads via `MOVZX` (unsigned), so they
  are modeled as `u8`. The `(long)iVar7` sign-extension (`MOVSXD`) is preserved
  by casting `i32 -> isize`.
- **No buffers/arrays:** there are no fixed-size stack buffers; all access is
  through the two caller-supplied `char*`. Loop bounds are governed solely by
  NUL terminators, exactly as in the binary.

## Memory-safety analysis (Q2)
The original memory-unsafe operations are the **unbounded pointer reads** of the
two C strings: every loop (`param_2[l+1]`, `param_1[l+1]`, the `'*'`-skip scan,
and the per-suffix scan) advances a bare pointer and stops only at a `'\0'`
byte. If either argument is **not NUL-terminated**, the function reads past the
end of the buffer (out-of-bounds read). A second, related hazard is **unbounded
recursion** on patterns containing `'*'`, which can exhaust the stack on
adversarial input (resource exhaustion rather than corruption).

**Disposition in the Rust port: the defect is REPRODUCED, not neutralized.**
The function's genuine contract is "two NUL-terminated C strings", and its data
flow is pointer walking with no length available, so a faithful port must do the
same unbounded reads. These are expressed with raw-pointer dereferences inside a
single `unsafe fn`; passing a non-terminated buffer reproduces the original
out-of-bounds read, and deep `'*'` nesting reproduces the recursion depth. Safe
Rust does **not** automatically catch this because raw-pointer `*p` /
`p.offset(n)` are explicitly outside the checked model.

How safe Rust *would* neutralize it (not done, to stay faithful): rewriting the
two parameters as bounded `&[u8]` slices and indexing them would turn every
over-read into a bounds-checked panic (defined, memory-safe failure) instead of
an out-of-bounds read — but that changes the observable interface and the
failure mode, so it was deliberately avoided per the translation constraints.

## `unsafe` blocks
There is exactly one `unsafe` surface: `ap_strcmp_match` is an `unsafe fn`
because its whole body does raw-pointer reads (`*param_1`, `*param_2.offset(..)`,
etc.). This is necessary — the recovered control/data flow operates on
NUL-terminated C strings with no length, which cannot be expressed in safe Rust
without adding bounds that the binary does not have. The test harness's `run`
wrapper contains the only other `unsafe` block (the call site), guarded by a
`debug_assert!` that both inputs are NUL-terminated.

## Entry point / harness
`main.rs` is a binary crate: the ported function plus a small `main` and a
`#[test]` that exercise benign wildcard inputs. Expected results were derived
from the decompiled control flow and confirmed by execution. The harness is for
build/behaviour validation only; no stubs were needed (the closure is complete).

## Assumptions, uncertainties, differences from Ghidra
- Return type: Ghidra prints `ulong`; the real/observable type is `int`
  (`-1/0/1`). The port uses `c_int`; no behavioural difference for the three
  defined return values.
- Parameter names `str`/`expected` are the conventional httpd names; the binary
  carries no parameter names, only the RDI/RSI storage, which is preserved.
- No omissions: the entire decompiled function is represented. The only
  structural (not semantic) deviations are the `goto`→structured-flow and
  `do/while`→`while` rewrites described above.

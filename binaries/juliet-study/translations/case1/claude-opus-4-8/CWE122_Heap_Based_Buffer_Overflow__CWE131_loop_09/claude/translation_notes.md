# Translation Notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09 (Q2, Case 1)

## Approach & program behavior
The binary is a stripped x86-64 PIE Juliet test case compiled as a **bad-only** build:
`main` (FUN_00101292) seeds the CRT RNG, prints `Calling bad()...`, calls the
vulnerable `bad` function (FUN_001011f9), then prints `Finished bad()` and returns 0.
No `good*` variants are present in the binary.

`bad()` allocates a heap buffer, copies a zero-filled stack `int source[10]` into it,
prints the first element with `printIntLine`, and frees it. The defect is the
allocation size, recovered from Ghidra as `malloc(10)` — 10 **bytes**, not
`10 * sizeof(int)` (40 bytes). The subsequent loop writes 10 `int`s into that 10-byte
region (CWE-131 incorrect size → CWE-122 heap overflow).

The translation reproduces the exact allocation size (10 bytes), control flow, and I/O.
It is a buildable, dependency-free Cargo crate (edition 2021).

## Function mapping (Ghidra FUN_<addr> → Rust)
| Ghidra | Rust | Role |
|---|---|---|
| FUN_001011f9 | `bad` | vulnerable function |
| FUN_00101292 | `main` | entry (recreated) |
| FUN_001012e1 | `print_line` | puts(s) — **reachable** |
| FUN_00101334 | `print_int_line` | printf("%d\n") — **reachable** |
| FUN_00101303 | `print_wline` | wprintf("%ls\n") |
| FUN_0010135b | `print_short_line` | "%hd\n" |
| FUN_00101386 | `print_float_line` | "%f\n" |
| FUN_001013bd | `print_long_line` | "%ld\n" |
| FUN_001013e7 | `print_long_long_line` | "%ld\n" |
| FUN_00101411 | `print_size_t_line` | "%zu\n" |
| FUN_0010143b | `print_hex_char_line` | "%02x\n" (signed char) |
| FUN_00101465 | `print_wchar_line` | "%ls\n" (single wchar) |
| FUN_0010149b | `print_unsigned_line` | "%u\n" |
| FUN_001014c2 | `print_hex_byte_line` | "%02x\n" (unsigned char) |
| FUN_001014ec | `print_double_line` | "%g\n" |
| FUN_00101519 | `print_struct_line` | "%d -- %d\n" |
| FUN_0010154b | `print_bytes_line` | per-byte "%02x" |
| FUN_001015ad | `decode_hex_chars` | sscanf hex-pair decode |
| FUN_0010168d | `decode_hex_wchars` | swscanf hex-pair decode (wide) |
| FUN_00101748 | `global_returns_true` | return 1 |
| FUN_00101753 | `global_returns_false` | return 0 |
| FUN_0010175e | `global_returns_true_or_false` | rand() % 2 |
| FUN_0010177c … FUN_001017f3 | `stub_<addr>` ×18 | empty functions present in binary |

All 40 application-defined functions are translated. Only `main`, `bad`,
`print_line`, and `print_int_line` are reachable at runtime in this build; the io.c
helpers, the `global_returns_*` trio, and the 18 empty stubs are present in the binary
but are dead code here (`#![allow(dead_code)]`).

## The unsafe operation and its fate in Rust — NEUTRALIZED
Original (decompiled) flaw:
```
local_10 = malloc(10);                              // 10 bytes
for (local_18 = 0; local_18 < 10; local_18++)
    local_10[local_18] = *(undefined4*)(source + local_18*4);  // 10 int writes = 40 bytes
```
The write at index 2 (`int` byte offset 8..12) already leaves the 10-byte allocation;
indices 2..9 overflow the heap by up to 30 bytes. In C this is silent corruption.

In the Rust port, the buffer is modeled as `Vec<u8>` of **exactly 10 bytes** (matching
`malloc(10)`), and each `int` store is a bounds-checked slice write
`data[off..off+4].copy_from_slice(...)`. At `i == 2` the range `8..12` exceeds the
length-10 slice, so safe Rust **panics** (`range end index 12 out of range for slice of
length 10`) and the process aborts with exit code 101 before `printIntLine` or
`Finished bad()` run.

**Mechanism: bounds check / panic.** The memory-safety defect is removed — the
out-of-bounds heap write cannot occur. No `unsafe` is used anywhere in the crate.

## Observable-behavior differences (recorded, not "fixed")
- Original (healthy allocator): prints `Calling bad()...`, `0`, `Finished bad()`, exits 0.
- Rust port: prints `Calling bad()...`, then panics → exits 101; the `0` line and
  `Finished bad()` are never reached.
This divergence is the *direct consequence* of the neutralization, not an intentional
logic change. Program logic, buffer size (10 bytes), source contents (all zero),
iteration count (10), and I/O ordering up to the fault point are preserved.

## Assumptions, inferences & uncertainties
- `main`/`bad` identities inferred from call structure and string references
  (`"Calling bad()..."`, `"Finished bad()"`); binary is stripped.
- The `_09` control-flow variant normally wraps the flaw in `if (GLOBAL_CONST_TRUE)`;
  that macro is a literal `1`, so no branch survives in the decompilation. Reproduced as
  straight-line code, matching the binary.
- `srand((unsigned)time(NULL))` is translated with a minimal internal LCG RNG seeded
  from the system clock. No reachable code consumes `rand()` in this build, so the RNG
  output is never observed; it is **not** bit-compatible with glibc and need not be.
- `decode_hex_chars` / `decode_hex_wchars`: the exact `sscanf`/`swscanf` format strings
  (DAT_0010206c / DAT_00102074) were not resolved; the hex-pair-to-byte semantics and
  early-exit control flow are reconstructed faithfully from the decompiled logic. These
  functions are unreachable dead code here, so this does not affect observable behavior.
- The 18 empty `stub_*` functions compile to no-ops; they are never referenced at
  runtime and carry no behavior.
- No external crates are used.

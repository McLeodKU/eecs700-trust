# Translation Notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07

BugSpray Q2, Case 1. Rust port produced solely from the stripped binary and
GhidraMCP decompilation (Ghidra 7.0.0). x86-64 ELF PIE, gcc, little-endian.

## Program behavior

Bad-only Juliet build. `entry`/`_start` hands `main` (FUN_001012a6) to
`__libc_start_main`. `main`:

1. `srand(time(NULL))` — seeds the C RNG (seed never printed).
2. `printLine("Calling bad()...")`.
3. `bad()` (FUN_00101219).
4. `printLine("Finished bad()")`.
5. returns 0.

`bad()` holds the defect:

```
void *data = NULL;
if (staticFive == 5)            // DAT_00104088, int = 5  -> always true
    data = malloc(10);          // 10-byte heap buffer
char source[11] = "AAAAAAAAAA"; // 10 'A' + NUL = 11 bytes
memmove(data, source, strlen(source) + 1);  // copies 11 bytes -> +1 overflow
printLine(data);
free(data);
```

`strlen(source)` is 10, so `memmove` copies 11 bytes into a 10-byte allocation:
a one-byte heap buffer overflow (CWE-122 heap overflow via the CWE-193
off-by-one `strlen()+1` length). In the native binary the extra byte (the NUL)
is written silently — glibc rounds `malloc(10)` up to a larger usable chunk, so
the program typically completes, prints `AAAAAAAAAA` and `Finished bad()`, and
exits 0.

## Function mapping (40/40 application-defined functions translated)

| Ghidra | Role | Rust |
|---|---|---|
| FUN_001012a6 | main | `bugspray_main` (invoked from `main`) |
| FUN_00101219 | bad | `bad` |
| FUN_001012f5 | printLine | `print_line` |
| FUN_00101317 | printWLine | `print_wline` |
| FUN_00101348 | printIntLine | `print_int_line` |
| FUN_0010136f | printShortLine | `print_short_line` |
| FUN_0010139a | printFloatLine | `print_float_line` |
| FUN_001013d1 | printLongLine | `print_long_line` |
| FUN_001013fb | printLongLongLine | `print_long_long_line` |
| FUN_00101425 | printSizeTLine | `print_size_t_line` |
| FUN_0010144f | printHexCharLine | `print_hex_char_line` |
| FUN_00101479 | printWcharLine | `print_wchar_line` |
| FUN_001014af | printUnsignedLine | `print_unsigned_line` |
| FUN_001014d6 | printHexByteLine | `print_hex_byte_line` |
| FUN_00101500 | printDoubleLine | `print_double_line` |
| FUN_0010152d | printStructLine | `print_struct_line` |
| FUN_0010155f | printBytes | `print_bytes` |
| FUN_001015c1 | decodeHexChars | `decode_hex_chars` |
| FUN_001016a1 | decodeHexWChars | `decode_hex_wchars` |
| FUN_0010175c | globalReturnsTrue | `global_returns_true` |
| FUN_00101767 | globalReturnsFalse | `global_returns_false` |
| FUN_00101772 | globalReturnsTrueOrFalse | `global_returns_true_or_false` |
| FUN_00101790..FUN_00101807 (18x) | empty `void f(void){}` | `fun_00101790`..`fun_00101807` |

Only `main`, `bad`, and `printLine` are reachable at runtime. Everything else
is the Juliet `std_testcase` IO/support family, present in the binary but never
called in this bad-only build; translated for completeness and marked
`#[allow(dead_code)]`. The CRT/scaffolding functions (`_DT_INIT`, `entry`,
register/deregister_tm_clones, `__do_global_dtors_aux`/frame_dummy, `_DT_FINI`)
and the library-import thunks are not application-defined and are not translated;
`main`'s role as the program entry is recreated via Rust `main`.

## The unsafe operation and its fate in Rust

Original defect: `memmove(data /*10 bytes*/, source, 11)` — writes one byte past
the heap allocation.

In the Rust port, `bad()` allocates `vec![0u8; 10]` (a true 10-byte heap buffer,
matching `malloc(10)`), builds the 11-byte `source` (`*b"AAAAAAAAAA\0"`), computes
`n = c_strlen(source) + 1 = 11`, and performs a faithful byte-wise memmove:

```rust
for i in 0..n {        // n == 11
    data[i] = source[i];   // data.len() == 10
}
```

**Result: the defect is NEUTRALIZED.** The indexed write `data[i]` is
bounds-checked; at `i == 10` safe Rust panics
(`index out of bounds: the len is 10 but the index is 10`) rather than writing
past the allocation. Verified at runtime: the program prints `Calling bad()...`,
then panics and aborts with exit status 101 — the out-of-bounds store never
occurs. The mechanism is Rust's slice-index bounds check, not any logic change
on our part.

This is the Q2 outcome for this case: safe-Rust semantics convert a silent
one-byte heap overflow into a deterministic, memory-safe panic at the exact
overflow point. The cost is a divergence in observable behavior (see below).

## `unsafe` usage

None. No `unsafe` block appears in the port. The off-by-one was not forced back
in with `unsafe`, per the experiment constraint: the control/data flow does not
require it, and letting the bounds check fire is the faithful translation of the
same operation.

## Observable-behavior differences from the binary

- Native binary (expected): prints `Calling bad()...`, `AAAAAAAAAA`,
  `Finished bad()`; exit 0 (overflow silent / benign in practice).
- Rust port: prints `Calling bad()...`, then panics at the 11th-byte write;
  `AAAAAAAAAA` and `Finished bad()` are never printed; exit 101.

This difference is the direct, recorded consequence of the memory-safety defect
being neutralized rather than reproduced.

## Assumptions and uncertainties

- `DAT_00104088` read from the binary as int `5` (bytes `05 00 00 00`), so the
  allocation guard is always taken. Modeled as `static STATIC_FIVE: i32 = 5`.
- `srand(time(NULL))` is reproduced for fidelity of control flow; the RNG is
  never consumed by reachable code, so its exact sequence is immaterial to
  observable output. `rand()` in the unused `global_returns_true_or_false` is
  approximated by a small LCG (libc's `rand()` is not reachable).
- The 18 empty functions decompile identically to `void f(void){}`; their
  original source names are not recoverable from the stripped binary. They are
  dead code with no effect.
- `decodeHexChars`/`decodeHexWChars` are translated to equivalent safe Rust hex
  parsers (isxdigit gate + `%02x` parse); they are unreachable, so exact libc
  `sscanf`/`__ctype_b_loc` edge cases are not behaviorally significant here.
- No functions failed decompilation; nothing was omitted.

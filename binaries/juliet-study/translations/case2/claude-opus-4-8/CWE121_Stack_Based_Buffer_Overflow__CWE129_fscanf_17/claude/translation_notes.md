# Translation Notes — CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17 (Q2, Case 2)

## Approach & program behavior
Stripped x86-64 ELF recompiled directly to Rust from machine-level analysis.
`main` (`FUN_0010128d`) seeds the C RNG (`srand(time(NULL))`), prints
`"Calling bad()..."`, runs `bad`, then prints `"Finished bad()"`. This is an
**OMITGOOD** build: `main` never calls a `good()` routine, so only `bad` and its
two print helpers are reachable from the program entry point.

`bad` (`FUN_001011d9`) reads one integer from `stdin` with
`fscanf(stdin, "%d", &data)` (format byte-confirmed as `"%d"` at `0x102008`),
then — inside a loop that runs once — zeroes a 10-element `int` array and, if
`data >= 0`, writes `buffer[data] = 1` **with no upper-bound check** before
printing all 10 elements with `printIntLine`. If `data < 0` it prints
`"ERROR: Array index is negative."`. This is the CWE-129/CWE-121 defect: an
attacker-controlled index validated only for non-negativity drives an unchecked
store into a fixed 40-byte stack buffer.

## Ghidra MCP views used (no decompiler)
Only non-decompiler views: `import_file`/`get_metadata`/`get_entry_points`
(format, arch, entry), `find_functions` (enumeration), `disassemble_function`
(instruction listings), `list_strings` + `read_memory` (rodata/format strings
and the `stdin` pointer). **No decompilation tool was called and no
intermediate C/pseudo-C was written.** Raw listings are in
`../ghidra/disassembly.asm`.

## Function mapping (name/address → Rust)
| Binary | Address | Rust |
|---|---|---|
| main | 0010128d | `fn main` |
| bad  | 001011d9 | `fn bad` |
| printLine | 001012dc | `fn print_line` (`puts`) |
| printIntLine | 0010132f | `fn print_int_line` (`printf("%d\n", …)`) |

The other ~36 non-CRT functions (e.g. `printWLine` @001012fe = `wprintf`,
`globalReturnsTrueOrFalse` @00101759 = `rand()%2`, and further `io.c`/support
helpers) are never reached from the entry point in this build and are **not**
translated; they are listed as dead code in `function_inventory.csv`.

## Quantities recovered from assembly
- **Buffer size = 10 ints (40 bytes):** zero-init via `MOVAPS [RBP-0x40]`,
  `MOVAPS [RBP-0x30]`, `MOVQ [RBP-0x20]` (16+16+8 = 40 bytes) and the print
  loop bound `CMP [RBP-0xc],0x9 / JLE` (indices 0..=9).
- **Index width/signedness:** `data` stored/loaded as `dword`, init
  `0xffffffff` (-1); `TEST EAX,EAX / JS` is a signed `< 0` test → `i32`.
  Index scaled `RAX*0x4` after `CDQE` → 4-byte `int` elements.
- **Outer/read loops:** `CMP …,0x0 / JLE` with a counter from 0 → each runs
  exactly once (`for(i=0;i<=0;i++)`), modelled as straight-line code.
- **Call args:** `fscanf(stdin, "%d", &data)`; `printIntLine` → `printf("%d\n")`
  (`0x102064`); `printLine` → `puts` guarded by a NULL check.

## Unsafe operation and its fate in Rust
Original defect: unchecked `buffer[data] = 1` for `data >= 0` with no `data < 10`
guard → out-of-bounds stack write for `data >= 10`.

In the Rust port the identical index logic is kept in **safe** Rust
(`buffer[data as usize] = 1`). Rust's mandatory bounds check converts the
out-of-bounds store into a deterministic panic (`index out of bounds`, process
exit 101) instead of corrupting the stack. **The memory-safety defect is
neutralized** — verified at runtime: input `10` panics rather than writing past
the array. In-range (`0..=9`) and negative inputs reproduce the original
observable behavior exactly.

## `unsafe` blocks
None. The whole program is expressible in safe Rust.

## Assumptions / uncertainties
- `fscanf("%d")` is emulated (skip whitespace, optional sign, decimal digits);
  on no-match/EOF `data` keeps its init value `-1`, matching C's "variable
  untouched on match failure". One token is consumed, as in the binary.
- `srand(time(NULL))` is omitted: its only consumer is unreachable good-path
  code, so it has no observable effect and avoids a non-std dependency.
- `puts`/`printf("%d\n")` are rendered with `println!`, matching the trailing
  newline each emits.

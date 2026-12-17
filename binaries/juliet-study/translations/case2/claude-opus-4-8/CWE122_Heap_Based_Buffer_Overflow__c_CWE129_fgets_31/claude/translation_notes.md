# Translation Notes — CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31

BugSpray Q2, Case 2: direct binary → Rust recompilation (no decompiler, no C intermediate).

## Ghidra views used (no decompiler)
Only machine-level / metadata views were used:
- `import_file`, `get_metadata`, `get_entry_points`, `find_functions`, `get_function_count`
- `disassemble_function` and `get_functions(fields=disassembly)` for raw listings
- `list_strings` and `read_memory` for string/format-literal contents
- call targets read directly from the `CALL` operands in the disassembly (PLT thunks)

No `decompile_function` / `force_decompile` / equivalent was called. No C or pseudo-C
reconstruction was produced in any file or as a reasoning artifact. Raw disassembly is
preserved verbatim in `ghidra/disassembly.asm`.

## Program behavior
ELF x86-64, GCC -O0, stripped. `_start` (0x101130) passes `0x10133d` to
`__libc_start_main`, so `main = 0x10133d`. This is a **bad-only** build: `main` seeds the
PRNG, prints `Calling bad()...`, calls `bad()`, prints `Finished bad()`, returns 0. There
is no `good()` path in the executed code.

`bad()` (0x101219):
1. `int data = -1;` and a zeroed 14-byte stack buffer `char data[14]` (RBP-0x26).
2. `fgets(data, 14, stdin)`; on success `data = atoi(data)`, else `printLine("fgets() failed.")`.
3. The value is copied twice (`dataCopy = data; data2 = dataCopy;`) — the intra-function
   data-flow characteristic of Juliet variant `_31`.
4. `int *array = malloc(10 * sizeof(int));` (`malloc(0x28)` = 40 bytes = 10 ints); on NULL, `exit(-1)`.
5. All 10 ints zeroed.
6. If `data2 >= 0`: **`array[data2] = 1;`** then `printIntLine(array[i])` for i in 0..9.
   Else: `printLine("ERROR: Array index is negative.")`.
7. `free(array)`.

## The memory-safety defect
Line 6 is the defect: `data2` is attacker-controlled (`atoi(fgets(...))`), bounds-checked
only for `>= 0`, never for `< 10`, yet it indexes a 10-element heap allocation. In the
original C, `data2 >= 10` writes a `1` past the end of the 40-byte heap block — **CWE-129
(improper validation of array index) leading to CWE-122 (heap-based buffer overflow).**

### What happens in the Rust port — NEUTRALIZED (yes)
The heap array is a `Vec<i32>` of length 10 and the write is the safe subscript
`array[data2 as usize] = 1;`. Rust bounds-checks every `Vec`/slice index: for
`data2 >= 10` it panics with `index out of bounds: the len is 10 but the index is N` and
the process aborts (exit 101) **before any out-of-bounds memory is written**. The heap
overflow is therefore removed by safe-Rust semantics, not by changing the program logic —
the unchecked index is still used exactly as in the binary; Rust simply refuses the OOB
write. No `unsafe` is used anywhere in the crate.

Smoke test confirms: input `3` sets `array[3]=1` and prints 10 lines (exit 0); input `20`
panics with the bounds-check message (exit 101).

## Recovered quantities (from assembly)
- Buffer size 14: `MOV ESI,0xe` passed to `fgets`, and two zeroing qword stores spanning
  RBP-0x26..RBP-0x18 (14 bytes).
- Heap size 40 / 10 ints: `MOV EDI,0x28` into `malloc`; element stride `[RAX*0x4]` (4-byte
  ints); loop bound `CMP ...,0x9 / JLE` (i = 0..9).
- `data` default -1: `MOV dword ptr [RBP-0x4],0xffffffff`.
- Index sign check: `CMP [RBP-0x10],0x0 / JS` → branch taken when negative, i.e. body runs
  for `data2 >= 0`.
- Return 0 from main: `MOV EAX,0x0` before `LEAVE/RET`; `exit(-1)` via `MOV EDI,0xffffffff`.
- Integer widths/signedness: `data` is a 32-bit signed int (dword, CDQE sign-extension when
  used as an index); `atoi` returns int.
- String/format literals read from memory: `"fgets() failed."` (0x102008),
  `"ERROR: Array index is negative."` (0x102018), `"Calling bad()..."` (0x102038),
  `"Finished bad()"` (0x102049), `"%d\n"` (0x10206c, printIntLine).

## Function mapping
40 application-defined functions; see `ghidra/function_inventory.csv` for the full
address list. Reachable at runtime: `main`, `bad`, `printLine`, `printIntLine`. The
remaining functions are std_testcase `io.c` support routines (print*/decode*/global*
families) compiled into the binary but never called from the executed path; they are
translated faithfully and marked `#[allow(dead_code)]`. Semantic names (printLine,
printIntLine, decodeHexChars, globalReturnsTrue, ...) are **inferred** from call signatures,
format strings, and libc calls — the binary is stripped, so Ghidra labels them `FUN_*`.

The 18 trailing functions 0x101827..0x10189e are 7-byte empty functions
(`push rbp; mov rbp,rsp; nop; pop rbp; ret`, GCC's `void f(void){}`). Their source purpose
is unknown (stripped) and none are referenced from the executed path; each is translated as
an empty Rust `fn` keeping its address-based name.

## Assumptions / uncertainties
- `fgets` is emulated: read ≤13 bytes, stop after a kept newline, into a 14-byte
  NUL-terminated buffer; returns `None` only when EOF is hit with zero bytes (fgets→NULL).
- `atoi` is reimplemented with C semantics (leading whitespace, optional sign, decimal
  digits, stop at first non-digit, 0 if none).
- `srand(time(NULL))` is executed (seeds a small std-only LCG stand-in). The only consumer
  of `rand()` is `globalReturnsTrueOrFalse`, which is never called, so the PRNG output is
  unobservable and the stand-in is not bit-identical to glibc — noted rather than pulling an
  external crate.
- Dead support functions preserve observed signatures/formats but their exact libc
  formatting (e.g. `%g`, `%f`) is approximated with Rust formatting; they are never exercised.
- CRT/linker glue (`_start`, `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`,
  `_DT_INIT/_DT_FINI`) and PLT import thunks are not application-defined and are not ported;
  Rust's own runtime provides the equivalents.

## Omissions
None among application-defined functions: all 40 are represented (22 with full bodies,
18 empty). The port does not claim to reproduce glibc's exact `rand()` stream (unobserved)
or printf locale/formatting edge cases in the dead support functions.

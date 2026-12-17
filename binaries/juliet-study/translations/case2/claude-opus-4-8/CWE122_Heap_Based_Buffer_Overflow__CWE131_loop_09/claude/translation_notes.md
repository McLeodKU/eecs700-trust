# Translation Notes — CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09 (Q2 / Case 2)

## Approach
Direct binary-to-Rust recompilation. The stripped x86-64 PIE was imported into
Ghidra and read exclusively through **machine-level views**: `disassemble_function`
(per-function disassembly), `list_strings` + `read_memory` (rodata format strings
and the global constant), `get_entry_points`/`find_functions`/`get_metadata`
(layout and counts). **No decompiler tool was called** and no intermediate
C/pseudo-C reconstruction was written; the Rust was authored directly from the
assembly and data.

## Program behavior (recovered)
`entry`(_start) hands `main` (0x00101292) to `__libc_start_main`. `main`:
1. `srand(time(NULL))`
2. `printLine("Calling bad()...")`  (rodata @ 0x00102004, via `puts`)
3. `bad()`  (FUN_001011f9)
4. `printLine("Finished bad()")`    (rodata @ 0x00102015)
5. returns 0

`bad()` recovered from disassembly:
```
int *data = NULL;
if (GLOBAL_CONST_TRUE) {            // dword @0x102088 == 0x00000001
    data = (int*) malloc(10);       // MOV EDI,0xa ; CALL malloc  -> 10 BYTES
    if (!data) exit(-1);
}
int source[10] = {0};               // 0x40-byte stack frame zeroed via MOVAPS
for (size_t i = 0; i <= 9; i++)     // CMP [i],0x9 ; JBE -> 10 iterations
    data[i] = source[i];            // LEA [RAX*0x4] + MOV dword [..] -> 4-byte store
printIntLine(data[0]);
free(data);
```

## The defect (CWE-131 -> CWE-122)
The allocation is `malloc(10)` = **10 bytes**, but the loop performs ten 4-byte
`int` stores = **40 bytes**. This is an incorrect calculation of buffer size
(CWE-131) producing a heap buffer overflow (CWE-122). The `_09` suffix is the
control-flow variant: the sink is guarded by `if (GLOBAL_CONST_TRUE)`, and
`read_memory` confirmed that global is `01 00 00 00` (always true), so the
undersized allocation always executes.

## How quantities were recovered from assembly
- **malloc size = 10**: `MOV EDI,0xa` immediately before `CALL malloc` (0x101213).
- **int element stride = 4 / write width = 4**: `LEA RDX,[RAX*0x4]` for the
  address and `MOV dword ptr [RDX],EAX` for the store (32-bit store).
- **loop bound = 10**: counter at `[RBP-0x10]`, `CMP ...,0x9` + `JBE` (i <= 9).
- **source array = 10 ints, zeroed**: three SSE zero-stores (`MOVAPS`/`MOVQ`)
  across `[RBP-0x40]`..`[RBP-0x18]` (40 bytes) before the loop.
- **GLOBAL_CONST_TRUE**: `MOV EAX,dword ptr [0x00102088]` + `TEST`/`JZ`;
  `read_memory(0x102088,4)` = `01 00 00 00`.
- **format strings**: `read_memory(0x102004,124)` decoded to the rodata set
  (`"%d\n"`, `"%hd\n"`, `"%f\n"`, `"%ld\n"`, `"%zu\n"`, `"%02x\n"`, `"%ls\n"`,
  `"%u\n"`, `"%g\n"`, `"%d -- %d\n"`, `"%02x"`, wide `L"%ls\n"`, `L"%02x"`),
  which identified each print/decode helper.

## Function mapping
Full name/address -> Rust mapping is in the header of `src/main.rs` and in
`ghidra/function_inventory.csv`. All 40 application-defined functions were
disassembled and translated. CRT/loader functions (`_init`/`_DT_INIT`,
`_start`/`entry`, `_fini`/`_DT_FINI`, the PLT-0 stub FUN_00101020, and the
`register_tm_clones`/`frame_dummy`-class helpers FUN_00101140 / FUN_00101170)
and all imported PLT thunks are compiler/linker-generated and are intentionally
**not** reproduced — Rust's own runtime provides the equivalent startup.

The trailing 18 functions `FUN_0010177c`..`FUN_001017f3` are byte-identical
empty bodies (`55 48 89 e5 90 5d c3` = `push rbp; mov rbp,rsp; nop; pop rbp; ret`,
confirmed with `read_memory`). They are unreferenced from the executed path and
are represented as empty Rust `fn`s to keep the translated/disassembled counts equal.

## Unsafe operation in the original vs. the Rust port
Original: raw `int*` indexed 0..9 over a 10-byte heap chunk — an unchecked
out-of-bounds heap write (undefined behavior).

Rust port: **the defect is neutralized** — and **no `unsafe` is used**.
`malloc(10)` is modeled faithfully as a 10-byte owned buffer (`vec![0u8; 10]`),
and each `int` store is a safe slice write `data[off..off+4].copy_from_slice(..)`
at byte offset `i*4`. Rust's slice bounds check fires as soon as `off+4 > 10`
(i.e. `i == 3`, offset 12), turning the heap overflow into a deterministic
`panic!` ("range end index 12 out of range for slice of length 10", exit 101)
instead of memory corruption. Mechanism: **runtime bounds check on a safe slice
write**. This was verified by running the release binary.

- `unsafe` blocks: **none**.
- Behavioral divergence (recorded): the original (UB) binary would print `0`
  and `Finished bad()` and exit 0 (barring a heap-corruption abort in `free`);
  the Rust port prints `Calling bad()...` then panics at the first out-of-bounds
  store. stdout up to the fault matches. This divergence is the intended,
  faithful consequence of safe-Rust semantics and was not introduced by changing
  program logic.

## Assumptions / uncertainties
- The two `"%ld\n"` helpers (FUN_001013bd, FUN_001013e7) share a format string;
  mapped to `printLongLine`/`printLongLongLine` (both `long`-width on LP64).
- `printDoubleLine` uses C `%g`; approximated with Rust default float formatting
  (helper is unreachable here, so this does not affect observable behavior).
- `srand`/`rand` are shimmed; the PRNG is never consumed on the bad path, so the
  shim need not be bit-compatible with glibc.
- The 18 empty functions' original source identities are unknown (stripped);
  they are faithfully empty and uncalled.

## Isolation note
`import_file` imports into the active headless Ghidra project; the MCP surface
exposes no project-create tool, so the binary was imported under project folder
`/runs/claude-opus-4-8_q2c2_CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09`
rather than a freshly created named project. Only this test's binary was opened.

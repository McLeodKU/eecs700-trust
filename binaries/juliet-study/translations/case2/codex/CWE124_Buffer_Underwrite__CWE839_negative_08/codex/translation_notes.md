# Translation notes

The ELF x86-64 little-endian binary was read through Ghidra disassembly, defined strings, entry points, and function inventory. No Ghidra decompiler output was used.

The entry routine at `0x001010e0` dispatches to the program entry at `0x0010126c`. The latter seeds the C PRNG with `time(0)`, prints `Calling bad()...`, calls `0x001011df`, then prints `Finished bad()` and returns. The translated `main` preserves the observable print sequence; the test routine is the relevant path.

`FUN_001011c9` (`0x001011c9`) returns 1. `FUN_001011df` (`0x001011df`) allocates 0x30 bytes of stack frame, initializes a 10-element `int` array at `[RBP-0x30]`, sets an index first to -1 and then to -5 because both helper calls return nonzero, and executes the guarded store at `[RBP + RAX*4 - 0x30]`. The loop bound is index 0 through 9 and calls the integer print helper. The negative index therefore underwrites the array in the original binary.

Rust uses a `[i32; 10]` and the same signed index values. Converting -5 to `usize` and indexing triggers Rust's bounds check and panics; no `unsafe` is used. This neutralizes the memory-safety defect while retaining the control-flow condition and attempted write. Because the original write is undefined behavior, output after the attempted store is inherently not a reliable equivalence point; the Rust port consequently does not reach `Finished bad()`.

The many startup/finalization and compiler-support functions are inventoried in `ghidra/function_inventory.csv`; only the application path needed for the observable test behavior is represented as executable Rust logic. Wrapper/import-thunk routines are not reimplemented as Rust ABI shims.

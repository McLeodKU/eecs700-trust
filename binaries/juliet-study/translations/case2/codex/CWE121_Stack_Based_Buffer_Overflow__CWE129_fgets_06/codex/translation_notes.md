The ELF was read through Ghidra disassembly, strings, raw data, and function inventory views; no decompiler output was used. The Rust crate recreates the observed main path: print Calling bad(), read stdin with fgets-like truncation, parse an integer, handle negative indices with the observed error, set one element in a ten-element integer array, print ten integers, and print Finished bad().

Application-defined functions at 001012b4 (main path), 00101303 (nullable puts wrapper), and 00101356 (integer print wrapper) map to Rust functions; FUN_001011e9 maps to bad. The remaining recovered application functions are represented by dead-code Rust stubs because no calls to them were observed on the entry path. Their addresses and raw evidence are in ghidra/disassembly.asm.

Assembly quantities: FUN_001011e9 subtracts 0x40 from RSP, initializes a ten-element region at RBP-0x40, passes 14 to the input helper, rejects values below zero, and loops while the print index is <= 9. The indexed store has no upper-bound check. The input is modeled with a 14-byte buffer and at most 13 bytes of data.

The original defect is a missing positive upper-bound check on the stack array. Rust preserves the unchecked logical index, but safe slice indexing inserts a bounds check; an index above 9 panics instead of writing beyond the array. No unsafe blocks are used.

Dead support routines, libc startup/termination behavior, exact libc buffering, and randomized seeding are omitted or approximated where they are not observable on the tested path. The assembly showed a call to time/srand in the wrapper, but no random value affects the recovered bad path.


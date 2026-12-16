Direct binary-to-Rust recompilation using Ghidra disassembly, strings, data items, and xrefs only. No decompiler output was used.

The ELF entry at 0x001010f0 reaches 0x001012cf. That routine prints `Calling bad()...`, calls 0x001011d9, then prints `Finished bad()`. Function 0x001011d9 creates two 16-byte-aligned dynamic stack regions, initializes an 11-byte `A` source, and copies source bytes through the terminating bound. The Rust version uses `[u8; 16]`; indexing remains safe and would panic rather than write beyond the array.

Application-defined function/address correspondence is recorded in `ghidra/function_inventory.csv`. Startup, teardown, and unobserved helpers are represented as minimal Rust stubs because their bodies do not affect the observed main path. The binary's `puts`, `strlen`, `srand`, and `time` imports were identified from call targets and strings; only the observed `puts` behavior is needed in the Rust crate.

The original defect is the dynamic-stack copy into a pointer whose initialization is conditional in the assembly. The port does not use `unsafe`; safe array indexing neutralizes an out-of-bounds write by bounds checking. No functionality unsupported by the observed path was added.

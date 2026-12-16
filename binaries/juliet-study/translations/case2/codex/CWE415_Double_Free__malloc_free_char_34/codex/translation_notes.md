# Translation notes

The binary is an ELF x86-64 little-endian executable. Its entry wrapper at 0x00101110 calls the Rust main; the application path at 0x00101253 prints Calling bad()..., invokes 0x001011f9, then prints Finished bad(). The 0x001011f9 path requests 0x64 (100) bytes with malloc, exits with -1 if the result is null, frees the pointer, copies it through two stack locals, and frees the copied pointer again. The Rust port preserves the observable successful-path messages and the 100-byte allocation.

Ghidra views used: program metadata, function inventory, entry points, imports, segments, strings, data items, callees, and raw function disassembly. No decompiler output was used.

Function mapping: all 47 application-defined functions in ghidra/function_inventory.csv were disassembled and represented. entry maps to Rust main; FUN_00101253 maps to the main control flow; FUN_001011f9 maps to bad; FUN_001012a2 maps to print_line. The remaining startup, PLT, teardown, and compiler/runtime helper functions have no independent Rust source-level behavior required by the translated execution path and are represented by the crate/runtime or by the direct calls they support.

The allocation size is the immediate EDI, 0x64 before malloc; the stack frame is 0x20 bytes and the pointer locals are at [RBP-0x8], [RBP-0x10], and [RBP-0x18]. The double free is not reproduced with unsafe: safe Rust owns and drops the Vec once, so Rust ownership neutralizes the second release. Allocation failure is handled by Rust's standard allocation failure behavior rather than an explicit exit(-1).

There are no unsafe blocks. The binary also contains generic library wrappers and startup/teardown routines; their ABI-level mechanics are not observable in the translated Rust crate.


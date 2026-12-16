# Translation notes

The binary was imported and analyzed with Ghidra MCP. Translation was written directly from disassembly, strings, data references, and cross-reference/call information; no decompiler output was used.

The observable path is entry at 0x00101100 -> Rust main, FUN_0010129c -> main, FUN_001011e9 -> bad, FUN_001012eb -> print_string, and FUN_0010133e -> print_int. The remaining application-defined functions are retained as Rust helper/startup stubs or direct formatting translations; their machine bodies are recorded in ghidra/disassembly.asm.

SUB RSP,0x40 and the zeroing stores at RBP-0x40 through RBP-0x20 identify an 8-element, 4-byte integer array. The input buffer begins at RBP-0x12; fgets receives 0xe, so the effective input capacity is 13 bytes plus the terminator. The index is a signed 32-bit value, and the array read uses index * 4 with only a negative test. The format strings observed were Calling bad()..., Finished bad(), fgets() failed., ERROR: Array index is negative, and %d\\n.

The original defect is a buffer overread when a nonnegative index is 8 or greater. Safe Rust preserves the missing upper-bound check at the source level but uses checked slice indexing, which panics instead of reading outside the eight-element array. No unsafe blocks are present.

The input path is modeled with standard input bytes, a 14-byte fixed buffer, a 13-byte maximum payload, newline termination, and decimal parsing. EOF/error handling is necessarily approximate because Rust's safe standard library does not expose the C fgets return pointer; empty input parses as zero.

Function correspondence is recorded in ghidra/function_inventory.csv; all 47 application-defined functions were successfully disassembled and have a Rust translation entry. Compiler flags for the original binary were not available.


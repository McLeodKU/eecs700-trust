Recompilation was performed directly from Ghidra disassembly, strings, imports, globals, data bytes, and control-flow/call observations. No decompiler output was used.

The executable is an x86-64 little-endian ELF. The entry path at 0x001010e0 transfers to application main at 0x00101230. Main calls the time/srand PLT entries, prints “Calling bad()...”, invokes 0x001011c9, then prints “Finished bad()”.

Function mapping: all 47 application-defined functions in ghidra/function_inventory.csv have Rust symbols. The meaningful application path maps 0x00101230 to FUN_00101230, 0x001011c9 to FUN_001011c9, 0x0010127f to FUN_0010127f, and 0x001012d2 to FUN_001012d2. Initialization, finalization, PLT-adjacent, and compiler-generated support functions are retained as minimal Rust shims where they do not affect the observed path.

At 0x001011c9, the assembly allocates 0x30 bytes and clears that region as twelve 32-bit elements. It stores -1, changes it to -5 when the global dword at 0x00104060 equals 5, and tests the index against 9 before indexing the buffer. The data bytes show 0x00104060 contains 5. The negative index therefore reads before the 12-element buffer in the original binary.

The Rust translation uses a [i32; 12] and get(index as usize). Safe Rust returns None for the converted out-of-range index, so the underread is neutralized without unsafe. No unsafe blocks are used.

Some helper routines are only reachable through library/locale paths or are compiler-generated stubs. Their exact external-library effects were not needed for the fixed main path and are documented as minimal shims rather than claimed as full libc reimplementations.


# Translation notes

The binary was imported and analyzed with Ghidra MCP. The port was written directly from disassembly, strings, raw data, and call/reference observations; no decompiler output was used.

The executable is an x86-64 little-endian ELF. The application-defined inventory contains 47 non-external, non-thunk functions in the init, text, and fini ranges. entry at 0x001010f0 is ELF startup; 0x0010128d is the application main path; 0x001011d9 is the bad path. The functions from 0x001012dc onward are formatted-output helpers and compiler-generated support/padding routines.

The main path prints Calling bad()..., calls the bad path, then prints Finished bad(). The bad path reserves 0x40 bytes, initializes an int index to -1, reads one decimal integer through fscanf, and uses a ten-element int32 buffer at offsets -0x40 through -0x18. The outer loop executes once; the inner loop prints ten elements using %d.

The original defect is the unchecked upper bound on the buffer index. The Rust port keeps the same logical indexing operation with [index as usize]; safe Rust adds a bounds check. Negative input follows the observed error branch. An index of 10 or greater panics rather than overwriting adjacent stack storage, so the defect appears neutralized by safe Rust bounds checking. No unsafe blocks are used.

Startup, PLT, init, fini, and padding functions are represented as program-boundary/support behavior rather than machine-level register-transfer routines. Their observable application behavior is covered by main, bad, and the output helpers. Exact libc parsing/formatting edge cases are approximated with standard-library token parsing and line output.


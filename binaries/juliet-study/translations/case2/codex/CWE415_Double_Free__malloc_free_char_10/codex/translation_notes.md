# Translation notes

Direct recompilation from Ghidra machine-level evidence only. The binary was imported and analyzed in Ghidra; evidence used was disassembly, strings, references, and callees. No decompiler output was used.

The executable is x86-64 little-endian ELF. Ghidra reported 47 non-external, non-thunk application-defined functions; all were disassembled successfully and are represented in the Rust crate. The startup/registration helpers are retained as no-op Rust stubs because they have no observable application behavior in this standalone crate. The call target at 0x00101257 is the application entry passed to __libc_start_main and is represented by fun_00101257; 0x001011f9 is the bad allocation/free path and 0x001012a6 is the conditional puts wrapper.

At 0x001011f9 the assembly allocates 0x64 (100) bytes when the global flag at 0x00104078 is nonzero, frees the saved pointer, then conditionally frees the same saved pointer again. Rust uses Option<Box<[u8; 100]>> and consumes it once; safe ownership prevents a second release. This neutralizes the double-free naturally, without unsafe code. Output strings recovered from .rodata include “Calling bad()...” and “Finished bad()”.

Uncertainties: exact libc formatting/locale behavior and process startup details are not reproduced; these are outside the application-defined behavior relevant to this case. No external dependencies are used.


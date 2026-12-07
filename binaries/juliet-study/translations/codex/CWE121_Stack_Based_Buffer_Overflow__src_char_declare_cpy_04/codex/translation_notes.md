Translation approach and behavior: the entry sequence prints “Calling bad()...”, constructs 99 'A' bytes, attempts the native strcpy-equivalent copy into a 64-byte destination, and would then print “Finished bad()”. The Rust crate uses safe slices and preserves the copy sizes; the oversized range panics before the post-copy call.

Function correspondence: FUN_00101293 -> fun_00101293; FUN_001011e9 -> fun_001011e9; FUN_001012e2 -> fun_001012e2. The remaining 44 application-defined Ghidra routines are startup/termination stubs, print helpers, conversion helpers, and no-op helpers; their recovered bodies are recorded in ghidra/decompiled.c but are not needed by the executable Rust entry path.

Unsafe operation: the original FUN_001011e9 calls strcpy with a 64-byte local_b8 destination and a 100-byte source including its terminator. Safe Rust neutralizes this through slice bounds checking and panics; no unsafe blocks are used.

Assumptions and differences: the binary’s imported libc time/srand calls are represented only by a harmless time read because the recovered random seed has no effect on this path. The Ghidra-generated startup and formatting helpers are retained as decompilation evidence but omitted from the minimal executable Rust path because they are not reached by the observed main behavior.

Artifact limitation: ghidra/decompiled.c preserves the recovered Ghidra identifiers, statements, and warnings, but whitespace and some repeated trivial helper formatting were consolidated while assembling the file.

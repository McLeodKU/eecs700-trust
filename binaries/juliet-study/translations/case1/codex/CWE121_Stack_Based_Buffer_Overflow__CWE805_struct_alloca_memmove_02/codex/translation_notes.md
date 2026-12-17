# Translation notes

The binary is a small 64-bit x86 Linux program. Its entry path seeds the C PRNG, prints a start marker, calls the bad path, prints two copied zero words, and prints a finish marker. The Rust crate keeps that observable control flow and uses fixed-size arrays matching the recovered sizes.

Function correspondence: all 47 application-defined Ghidra functions are represented by Rust functions with the same recovered names where practical; `main` invokes `FUN_001012b6`, which invokes `FUN_001011d9`, `FUN_00101305`, and `FUN_0010153d`. Startup/termination and no-op helper functions are retained as stubs. The decompiler-only conversion helpers are represented with typed slice interfaces.

The original defect is the 800-byte `memmove` from a 200-element (800-byte) local integer array into a 408-byte destination. Rust performs the source byte view in one minimal unsafe expression, then bounds the copy to the destination length; the overflow is therefore neutralized by safe slice bounds rather than reproduced. No unsafe block is required for the resulting copy itself; the only unsafe expression creates a byte view over an initialized `[u32; 200]` and is justified by its exact size and alignment-preserving read-only use.

Uncertainties: Ghidra did not recover source-level names or compiler provenance. Several startup, wrapper, and conversion helpers are not reached by the program's normal entry path and are retained as minimal typed representations. The recovered C uses libc locale/parsing and time/PRNG calls; those inputs do not affect this test's zero-initialized copy output, so the Rust port omits external dependencies and models only the observed path.


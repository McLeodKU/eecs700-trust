Translation approach and behavior: the recovered entry path is represented as `main -> FUN_0010133d -> FUN_00101219`. Input is read into a 14-byte buffer, parsed as a signed integer, and used to select one of ten zero-initialized 32-bit elements. The output helpers and recovered conversion helpers are represented with safe Rust equivalents.

Function correspondence: `FUN_0010133d`, `FUN_00101219`, `FUN_0010138c`, `FUN_001013ae`, `FUN_001013df`, `FUN_00101406`, `FUN_00101431`, `FUN_00101468`, `FUN_00101492`, `FUN_001014bc`, `FUN_001014e6`, `FUN_00101510`, `FUN_00101546`, `FUN_0010156d`, `FUN_00101597`, `FUN_001015c4`, `FUN_001015f6`, `FUN_00101658`, `FUN_00101738`, `FUN_001017f3`, `FUN_001017fe`, `FUN_00101809`, and the no-op support functions map directly by name. `entry`, PLT thunks, and loader/finalizer functions are represented by Rust startup or no-op behavior where they have no application-visible work.

Original defect and Rust behavior: the binary allocates 40 bytes and writes `1` at `local_18 * 4` after checking only that the index is nonnegative. Safe Rust uses `Vec<i32>` indexing, so indices 10 or greater trigger a bounds-check panic rather than an out-of-bounds heap write. The defect is therefore neutralized by safe Rust bounds checks; it is not reproduced with `unsafe`.

Unsafe blocks: none.

Assumptions and uncertainties: loader/PLT routines and compiler-generated no-op routines are not meaningful Rust application logic. Ghidra's decompiler showed several generic helper functions and wide-character conversion routines; their safe Rust forms are included where practical, but locale-specific libc formatting and wide-character semantics are not reproduced exactly. No original source was consulted.

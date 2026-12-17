Translation approach: safe Rust 2021, standard library only. `main` invokes the recovered `FUN_001012b2` flow, which prints the two status messages and the formatted C string.

Function mapping: all 47 Ghidra application-defined functions are represented by Rust functions with corresponding names. The compiler/runtime initialization and no-op functions are retained as stubs; helper formatting and conversion routines are represented with typed Rust equivalents or minimal stubs where they are not reachable from the observed entry path.

The defect is in `FUN_00101219`: the binary allocates 50 bytes but calls `snprintf` with a size of 100 while formatting a 99-byte source. In Rust, the destination is a 50-byte `Vec<u8>` and the copy length is bounded to 49 bytes, preserving the observable truncated output while preventing the heap overwrite through slice bounds.

No `unsafe` blocks are used. The original malloc/free, snprintf, memset, and output calls are modeled with Rust allocation, initialization, bounded copying, and printing. The exact libc time/random seed and unreachable conversion-library behavior are not material to the observed path and are documented as simplified.

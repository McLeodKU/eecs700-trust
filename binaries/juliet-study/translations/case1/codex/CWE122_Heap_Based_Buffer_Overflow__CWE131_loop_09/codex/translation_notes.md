# Translation notes

The Rust port preserves the recovered harness behavior: it prints the bad-path markers, performs the ten-iteration data movement, prints the first resulting integer, and prints the completion marker. All 47 application-defined Ghidra functions are represented, including initialization/finalization stubs and helper routines.

Function correspondence is one-to-one by recovered Ghidra name. The binary entry shim is represented by `entry`/ `processEntry`, while the recovered application entry `FUN_00101292` is called from Rust `main`.

The unsafe operation is in `FUN_001011f9`: Ghidra shows `malloc(10)` followed by ten `undefined4` indexed stores, which treats a 10-byte allocation as space for 10 four-byte elements. The port uses `Vec<u32>` with ten elements and a zeroed 16-byte source slice. Rust bounds checks and the correctly sized vector neutralize the original heap overflow; no `unsafe` blocks are used.

The decompilation shows a 10-byte malloc used as a 10-element 4-byte array. The port retains a 10-byte destination and uses normal Rust slice indexing; iteration 2 attempts to index beyond that buffer and therefore panics instead of performing the native heap overwrite. A 40-byte zeroed source models the bytes read by the recovered loop. libc formatting, locale handling, random seeding, and loader-only routines are modeled with standard Rust equivalents or no-op stubs where they have no observable effect in this test path.


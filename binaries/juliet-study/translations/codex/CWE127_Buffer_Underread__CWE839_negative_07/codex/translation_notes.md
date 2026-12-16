Translation approach: the observable application path is recreated in safe Rust. `FUN_00101230` becomes the program entry behavior and `main`; it prints “Calling bad()...” and “Finished bad()”. The decompiler's startup/loader routines are represented by Rust's runtime and are not duplicated.

Function mapping: `FUN_0010127f`, `FUN_001011c9`, `FUN_001012d2`, the formatting helpers, byte-dump helper, hex decoders, and constant/random helpers map to same-purpose `fun_...` Rust functions. `entry` maps to `main`; empty initialization/finalization functions map to empty Rust functions where useful. `_DT_INIT`, `FUN_00101020`, and `_DT_FINI` are startup/unreachable equivalents and are omitted.

The original unsafe operation is in `FUN_0010154b` and `FUN_0010162b`: decoded bytes are written through `param_1` while input indexing is derived from the caller-supplied length. Rust uses slices and bounds checks, so an invalid output write panics instead of corrupting memory; the defect is therefore neutralized. No `unsafe` blocks are used.

The decompiler showed `DAT_00104060 == 5` guarding the bad sink, but did not provide a symbolized initializer. The Rust port models the observed zero-initialized global value, so that branch is not taken on the normal path. `FUN_00101403`'s wide-character formatting is approximated with ordinary integer output because the recovered call is ABI-dependent and unreachable from the normal path.

All 47 application-defined functions returned successful Ghidra decompilations. The decompiled file preserves the recovered C-like bodies and warnings; formatting is kept compact where the MCP response returned the body as a single logical line.

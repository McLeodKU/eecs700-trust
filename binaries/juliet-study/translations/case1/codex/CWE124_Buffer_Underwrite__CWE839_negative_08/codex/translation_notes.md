# Translation notes

The binary is a small Juliet-style test program. Its reachable behavior seeds the C PRNG, prints `Calling bad()...`, executes the bad path, prints ten integer lines, and then prints `Finished bad()`. The Rust crate uses safe Rust and preserves the recovered call structure and output sequence.

Function correspondence: the entry/runtime initialization functions (_DT_INIT, FUN_00101020, entry, FUN_00101110, FUN_00101140, _FINI_0, _INIT_0, _DT_FINI) are represented by the Rust process entry and runtime-managed initialization. FUN_001011c9, FUN_001011d4, FUN_001011df, FUN_0010126c, FUN_001012bb, FUN_001012dd, FUN_0010130e, FUN_00101335, FUN_00101360, FUN_00101397, FUN_001013c1, FUN_001013eb, FUN_00101415, FUN_0010143f, FUN_00101475, FUN_0010149c, FUN_001014c6, FUN_001014f3, FUN_00101525, FUN_00101587, FUN_00101667, and FUN_00101722 through FUN_001017cd are represented by corresponding Rust helpers or equivalent runtime behavior. Imported libc thunks are not application-defined and are not translated.

The defect is the write through `local_c` at `local_38 + (long)local_c * 4`. Ghidra recovers `local_c = -5`, so the native binary writes before the 16-byte local buffer. Safe Rust checks the signed index before conversion and skips the write; no `unsafe` block is used. The resulting port neutralizes the underwrite, while retaining the subsequent ten-value output behavior using a zero-initialized fixed buffer.

The decompiler's recovered helper functions for hexadecimal parsing and formatting are included as safe equivalents where practical. They are not reached by the recovered main path. The exact libc locale/PRNG behavior is not reproduced because the reachable path does not use the random result and no external crates are required.


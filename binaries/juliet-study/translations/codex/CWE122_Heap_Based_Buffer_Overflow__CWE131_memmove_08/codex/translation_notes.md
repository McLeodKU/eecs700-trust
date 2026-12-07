# Translation notes

The recovered program seeds the C PRNG, prints `Calling bad()...`, allocates 10 bytes, constructs 40 zero bytes from three local objects, calls `memmove` for 40 bytes into the 10-byte allocation, prints the first 32-bit value, frees the allocation, and prints `Finished bad()`. The Rust crate preserves the call structure and includes all 49 application-defined functions; loader/CRT stubs are represented as no-ops.

Function names are preserved where Rust permits them. `FUN_001012a1` is the translated program body called by `entry`; `FUN_0010121f` is the bad path. The small formatting helpers map to `println!`/`print!`; the recovered conversion helpers are retained with safe slice parameters.

The original defect is the 40-byte `memmove` into a 10-byte heap allocation. Rust uses `Vec<u8>` with length 10 and `copy_from_slice` with a 40-byte source. Safe Rust checks slice lengths and panics before any out-of-bounds write, so the defect is neutralized by a bounds check rather than reproduced with `unsafe`.

No `unsafe` blocks or external dependencies are used. Exact libc locale parsing, wide-character formatting, PRNG seeding, and CRT initialization behavior are not needed by the reachable bad path and are represented only by safe stubs. Ghidra's undefined types and imported functions required inference for Rust signatures.

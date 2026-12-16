# Translation notes

The binary is an ELF x86-64 little-endian Juliet test. The recovered entry path calls `FUN_001012e4`, which prints status messages and invokes `FUN_00101229`. That function allocates 0x32 bytes, initializes 0x31 bytes to 'A', constructs a 99-byte local buffer, computes its string length, and copies that length from the allocation before printing and freeing it.

All 47 application-defined, non-thunk functions were decompiled successfully and represented in Rust. The behaviorally relevant functions map directly: `FUN_001012e4` is the Rust driver, `FUN_00101229` is the bad-path operation, and `FUN_00101333` prints a line. Remaining helper/startup functions are present as no-op Rust stubs because they have no observable effect in the recovered path.

The original defect is an over-read: the native `memcpy` length comes from a 99-byte local string while the source allocation is only 0x32 bytes. The Rust port uses a fixed 99-byte array and limits the copy to the source slice length, so safe Rust neutralizes the out-of-bounds read by construction. No `unsafe` blocks are used.

The exact allocator-adjacent bytes read by native undefined behavior are not knowable from the decompiler output, so the Rust output after the initialized source bytes is intentionally not claimed identical. No external dependencies are used.


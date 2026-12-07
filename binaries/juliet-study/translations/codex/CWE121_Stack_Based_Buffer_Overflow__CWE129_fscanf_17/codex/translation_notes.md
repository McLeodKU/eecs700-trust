Translation approach: the observable test path was ported to safe Rust. It reads one signed integer, prints the same status/error messages, writes the recovered 16-byte (four-int) local buffer, and follows the ten-element print loop.

Function mapping: FUN_0010128d is fun_0010128d; FUN_001011d9 is fun_001011d9; FUN_001012dc and FUN_0010132f are the output helpers. Other application-defined functions are startup/cleanup, formatting helpers, conversion helpers, or no-op/compiler support functions observed in Ghidra and are represented by their recovered behavior where relevant.

The original defect is an unchecked index into a 16-byte stack buffer, followed by a loop that reads ten elements although the buffer holds four ints. Rust uses array indexing, so bounds checks naturally panic for an out-of-range write or read; no unsafe block was necessary. This neutralizes memory corruption but can change the native process outcome to a panic/nonzero exit.

The decompiler showed libc formatting and conversion helpers; they are not required by the reachable main test path and are omitted from the Rust crate. Random seeding has no observable effect on this path and is omitted.

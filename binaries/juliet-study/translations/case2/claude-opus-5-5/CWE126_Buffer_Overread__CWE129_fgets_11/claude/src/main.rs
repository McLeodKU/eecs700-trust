//! Rust recompilation of CWE126_Buffer_Overread__CWE129_fgets_11, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// FUN_001011e9: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x4]
    // Guards call the shared helper FUN_00101752 (returns 1).
    if io::global_returns_true() != 0 {
        // [RBP-0x12]: 14-byte input buffer (fgets size 0xe), zero-filled.
        let mut input = [0u8; 14];
        if io::fgets_stdin(&mut input, 14) {
            data = io::atoi(&input);
        } else {
            io::print_line(Some(b"fgets() failed.")); // .rodata 0x102008
        }
    }
    if io::global_returns_true() != 0 {
        // [RBP-0x40..-0x18]: ten zeroed 32-bit ints.
        let buffer = [0i32; 10];
        if data >= 0 {
            // Lower bound only (`JS`). The binary reads buffer[data] for any
            // non-negative data; the safe index panics for data >= 10.
            io::print_int_line(buffer[data as usize]);
        } else {
            // .rodata 0x102018 (no trailing period in the binary)
            io::print_line(Some(b"ERROR: Array index is negative"));
        }
    }
}

/// FUN_0010129c: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102037
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102048
}

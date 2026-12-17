//! Rust recompilation of CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102008 holds 5; the code compares immediate 5 with 5.
const STATIC_CONST_FIVE: i32 = 5;

/// FUN_001011e9: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x4]
    if STATIC_CONST_FIVE == 5 {
        // [RBP-0x16]: 14-byte input buffer (fgets size 0xe), zero-filled.
        let mut input = [0u8; 14];
        if io::fgets_stdin(&mut input, 14) {
            data = io::atoi(&input);
        } else {
            io::print_line(Some(b"fgets() failed.")); // .rodata 0x10200c
        }
    }
    if STATIC_CONST_FIVE == 5 {
        // [RBP-0x40..-0x18]: 40 zeroed bytes = ten 32-bit ints on the stack.
        let mut buffer = [0i32; 10];
        if data >= 0 {
            // Lower bound only (`JS`): the binary writes buffer[data] = 1 at any
            // non-negative index; the safe index panics for data >= 10.
            buffer[data as usize] = 1;
            for v in &buffer {
                io::print_int_line(*v);
            }
        } else {
            io::print_line(Some(b"ERROR: Array index is negative.")); // .rodata 0x102020
        }
    }
}

/// FUN_001012b4: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102040
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102051
}

//! Rust recompilation of CWE127_Buffer_Underread__CWE839_negative_07, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.data` 0x00104060: 32-bit global, initial value 5 (read_memory).
static STATIC_FIVE: i32 = 5;

/// FUN_001011c9: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x4] = 0xffffffff
    if STATIC_FIVE == 5 {
        data = -5; // 0xfffffffb
    }
    if STATIC_FIVE == 5 {
        // [RBP-0x30..-0x8]: 40 zeroed bytes = ten 32-bit ints
        let buffer = [0i32; 10];
        // Only the upper bound is checked (`CMP data,0x9; JG`).
        if data <= 9 {
            // CDQE then [RBP + idx*4 - 0x30]: a negative index reads below the
            // array. Converted to usize, -5 becomes a huge index and the safe
            // index operation panics instead of reading out of bounds.
            io::print_int_line(buffer[data as usize]);
        } else {
            io::print_line(Some(b"ERROR: Array index is too big.")); // .rodata 0x102008
        }
    }
}

/// FUN_00101230: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102027
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102038
}

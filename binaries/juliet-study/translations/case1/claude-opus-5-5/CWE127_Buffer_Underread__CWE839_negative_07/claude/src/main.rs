//! Rust port of CWE127_Buffer_Underread__CWE839_negative_07 (from Ghidra output + disassembly).
mod io;

/// File-scope int at 0x00104060 (.data, value 5, never written).
static STATIC_FIVE: i32 = 5;

/// FUN_001011c9: reads element -5 of a 10-int stack array (upper-bound check only).
/// Ghidra's decompiler folded most of this function away ("Removing unreachable block");
/// the logic below follows the disassembly.
fn bad() {
    let mut data: i32 = -1; // [rbp-0x4] = 0xffffffff
    if STATIC_FIVE == 5 {
        data = -5; // 0xfffffffb
    }
    if STATIC_FIVE == 5 {
        let buffer = [0i32; 10]; // 40 zeroed bytes at rbp-0x30
        if data <= 9 {
            // Original: printIntLine(buffer[data]) -> reads 20 bytes before the array.
            // `-5 as usize` is out of range; the bounds check panics instead.
            io::print_int_line(buffer[data as usize]);
        } else {
            io::print_line(Some(b"ERROR: Array index is too big."));
        }
    }
}

/// FUN_00101230 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

//! Rust recompilation of CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

use std::io::Read;

/// `fscanf(stdin, "%d", &data)` (format string at .rodata 0x102008). The return
/// value is ignored by the binary, so on a matching failure or EOF `data` keeps
/// its previous value. A successful conversion behaves like strtol on the digit
/// run (64-bit saturation) stored into a 32-bit int.
fn fscanf_int(data: &mut i32) {
    let mut input = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut input);
    let mut i = 0usize;
    while i < input.len() && matches!(input[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let start = i;
    if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
        i += 1;
    }
    if i < input.len() && input[i].is_ascii_digit() {
        *data = io::atoi(&input[start..]);
    }
}

/// FUN_001011d9: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x10]
    // for (i = 0; i < 1; i++)
    for _ in 0..1 {
        fscanf_int(&mut data);
    }
    // for (j = 0; j < 1; j++)
    for _ in 0..1 {
        // [RBP-0x40..-0x18]: ten zeroed 32-bit ints.
        let mut buffer = [0i32; 10];
        if data >= 0 {
            // Lower bound only (`JS`). The binary writes buffer[data] = 1 for any
            // non-negative data; the safe index panics for data >= 10.
            buffer[data as usize] = 1;
            for v in &buffer {
                io::print_int_line(*v);
            }
        } else {
            io::print_line(Some(b"ERROR: Array index is negative.")); // .rodata 0x102010
        }
    }
}

/// FUN_0010128d: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102030
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102041
}

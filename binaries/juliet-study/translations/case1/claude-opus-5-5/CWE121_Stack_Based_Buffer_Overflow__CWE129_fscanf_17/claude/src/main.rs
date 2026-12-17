//! Rust port of CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17 (from Ghidra output).
mod io;

use std::io::Read;

/// `fscanf(stdin, "%d", &out)`: skips whitespace, accepts an optional sign and decimal
/// digits. On a matching failure or EOF `out` is left unchanged (returns false).
/// The value is converted as glibc does (strtol to 64-bit with saturation, then stored
/// into a 32-bit int).
fn fscanf_int(out: &mut i32) -> bool {
    let mut input = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut input);
    let mut i = 0;
    while i < input.len() && matches!(input[i], b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') {
        i += 1;
    }
    let start = i;
    if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < input.len() && input[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return false;
    }
    let mut token = input[start..i].to_vec();
    token.push(0);
    *out = io::atoi(&token);
    true
}

/// FUN_001011d9: reads an index with fscanf and writes 1 into a 10-int stack array at it.
fn bad() {
    let mut data: i32 = -1;
    for _ in 0..1 {
        fscanf_int(&mut data);
    }
    for _ in 0..1 {
        let mut buffer = [0i32; 10]; // local_48/local_38/local_28: 40 zeroed bytes
        if data < 0 {
            io::print_line(Some(b"ERROR: Array index is negative."));
        } else {
            // Original: *(int *)(buffer + data*4) = 1 with only a lower-bound check.
            // Safe indexing bounds-checks this (panics for data >= 10).
            buffer[data as usize] = 1;
            for v in buffer.iter() {
                io::print_int_line(*v);
            }
        }
    }
}

/// FUN_0010128d (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

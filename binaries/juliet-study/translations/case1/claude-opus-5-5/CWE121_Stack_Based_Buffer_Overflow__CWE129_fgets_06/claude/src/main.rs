//! Rust port of CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06 (from Ghidra output).
mod io;

/// FUN_001011e9: reads an index from stdin and writes 1 into a 10-int stack array at it.
fn bad() {
    let mut data: i32 = -1;
    let mut input_buf = [0u8; 14]; // local_1e[14], fgets(.., 0xe, stdin)
    if !io::fgets_stdin(&mut input_buf, 14) {
        io::print_line(Some(b"fgets() failed."));
    } else {
        data = io::atoi(&input_buf);
    }
    let mut buffer = [0i32; 10]; // local_48/local_38/local_28: 40 zeroed bytes
    if data < 0 {
        io::print_line(Some(b"ERROR: Array index is negative."));
    } else {
        // Original: *(int *)(buffer + data*4) = 1 with only a lower-bound check.
        // Safe Rust indexing bounds-checks this (panics for data >= 10).
        buffer[data as usize] = 1;
        for v in buffer.iter() {
            io::print_int_line(*v);
        }
    }
}

/// FUN_001012b4 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

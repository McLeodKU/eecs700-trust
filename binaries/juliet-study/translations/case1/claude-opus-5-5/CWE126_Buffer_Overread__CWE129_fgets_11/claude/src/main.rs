//! Rust port of CWE126_Buffer_Overread__CWE129_fgets_11 (from Ghidra output).
mod io;

/// FUN_001011e9: reads an index from stdin and prints a 10-int stack array element at it.
fn bad() {
    let mut data: i32 = -1;
    if io::global_returns_true() != 0 {
        let mut input_buf = [0u8; 14]; // local_1a[14], fgets(.., 0xe, stdin)
        if !io::fgets_stdin(&mut input_buf, 14) {
            io::print_line(Some(b"fgets() failed."));
        } else {
            data = io::atoi(&input_buf);
        }
    }
    if io::global_returns_true() != 0 {
        let buffer = [0i32; 10]; // local_48/local_38/local_28: 40 zeroed bytes
        if data < 0 {
            io::print_line(Some(b"ERROR: Array index is negative"));
        } else {
            // Original reads *(int *)(buffer + data*4) with only a lower-bound check.
            // Safe indexing bounds-checks the read (panics for data >= 10).
            io::print_int_line(buffer[data as usize]);
        }
    }
}

/// FUN_0010129c (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

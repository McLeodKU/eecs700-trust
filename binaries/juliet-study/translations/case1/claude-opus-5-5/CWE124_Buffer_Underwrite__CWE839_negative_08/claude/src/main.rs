//! Rust port of CWE124_Buffer_Underwrite__CWE839_negative_08 (from Ghidra output).
mod io;

/// FUN_001011c9: file-local predicate, always 1.
fn static_returns_true() -> i32 {
    1
}

/// FUN_001011d4: file-local predicate, always 0 (no callers in the binary).
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

/// FUN_001011df: writes 1 into a 10-int stack array at index -5 (upper bound check only).
fn bad() {
    let mut data: i32 = -1;
    if static_returns_true() != 0 {
        data = -5;
    }
    if static_returns_true() != 0 {
        let mut buffer = [0i32; 10]; // local_38/local_28/local_18: 40 zeroed bytes
        if data < 10 {
            // Original: *(int *)(buffer + (long)data * 4) = 1 -> 20 bytes before the array.
            // `data as usize` turns -5 into a huge index; the bounds check panics.
            buffer[data as usize] = 1;
            for v in buffer.iter() {
                io::print_int_line(*v);
            }
        } else {
            io::print_line(Some(b"ERROR: Array index is negative."));
        }
    }
}

/// FUN_0010126c (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

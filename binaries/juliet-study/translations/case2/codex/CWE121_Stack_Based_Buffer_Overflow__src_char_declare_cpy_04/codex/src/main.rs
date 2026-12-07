use std::io::{self, Write};

fn print_line(s: &str) { println!("{s}"); }

fn bad() {
    // Assembly initializes 99 bytes to 'A' and appends a NUL terminator.
    let mut source = [0u8; 100];
    source[..99].fill(b'A');
    // The destination occupies the recovered 50-byte stack region.  The
    // original strcpy writes 100 bytes; this safe copy reports that defect.
    let mut destination = [0u8; 50];
    destination.copy_from_slice(&source);
    let end = source.iter().position(|&b| b == 0).unwrap_or(source.len());
    print_line(std::str::from_utf8(&destination[..end]).unwrap_or(""));
}

fn main_wrapper() {
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}

fn main() { let _ = io::stdout().flush(); main_wrapper(); }

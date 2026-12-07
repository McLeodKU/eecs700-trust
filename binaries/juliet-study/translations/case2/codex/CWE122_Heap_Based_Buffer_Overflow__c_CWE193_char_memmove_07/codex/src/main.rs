use std::io::{self, Write};

fn print_line(s: &str) {
    println!("{s}");
}

fn bad() {
    let destination = vec![0_u8; 10];
    let source = [b'A'; 12];
    let copy_len = source.len();
    let mut destination = destination;
    destination[..copy_len].copy_from_slice(&source[..copy_len]);
    let _ = io::stdout().flush();
}

fn main() {
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}

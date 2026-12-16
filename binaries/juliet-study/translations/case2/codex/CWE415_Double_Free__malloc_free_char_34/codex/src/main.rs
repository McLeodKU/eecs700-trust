fn bad() {
    // The binary requests 100 bytes, frees the allocation, then frees an alias
    // to the same allocation. Safe Rust owns the allocation exactly once.
    let buffer = vec![0_u8; 100];
    drop(buffer);
}

fn print_line(message: &str) {
    println!("{message}");
}

fn main() {
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}


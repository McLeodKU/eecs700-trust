use std::io::{self, Write};

fn print_line(s: &str) { println!("{s}"); }

// 00101219: malloc(0x32), initialize, memset a 0x63-byte local to 'C',
// then snprintf(heap, 0x64, format, local), and free(heap).
fn bad() {
    let mut heap = vec![0u8; 0x32];
    let mut local = [0u8; 0x63];
    local.fill(b'C');
    // The source call permits up to 0x63 bytes into a 0x32-byte allocation.
    // Safe Rust grows the Vec instead of permitting an out-of-bounds write.
    let text = String::from_utf8_lossy(&local);
    heap.clear();
    heap.extend_from_slice(text.as_bytes());
    let _ = io::stdout().flush();
}

fn main() {
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad() ");
}

// Application-defined no-op/constant helpers recovered from the binary.
fn helper_true() -> i32 { 1 }
fn helper_false() -> i32 { 0 }
fn helper_noop() {}


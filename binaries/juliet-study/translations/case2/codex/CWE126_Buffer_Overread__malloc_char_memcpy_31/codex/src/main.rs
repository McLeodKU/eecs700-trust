use std::io::{self, Write};

fn print_line(s: &str) { println!("{s}"); }

// FUN_00101229: malloc(0x32), fill 0x31 bytes with 'A', then request a
// 0x63-byte memcpy from that 0x32-byte allocation. Rust slice bounds make
// the invalid source read fail instead of reading beyond the allocation.
fn bad() {
    let src = vec![b'A'; 0x32];
    let mut dst = [b'C'; 0x63];
    let requested = 0x63usize;
    let _ = src[requested]; // safe-Rust equivalent of the invalid read
    dst[..requested].copy_from_slice(&src[..requested]);
    dst[0] = 0;
    print_line(std::str::from_utf8(&dst).unwrap_or(""));
}

fn good() {}
fn print_hex(v: u32) { println!("{v:02x}"); }
fn print_int(v: i32) { println!("{v}"); }
fn print_char(v: i8) { println!("{v}"); }
fn print_uint(v: u8) { println!("{v}"); }
fn print_double(v: f64) { println!("{v}"); }
fn print_ptr<T>(p: *const T) { println!("{p:p}"); }
fn print_struct(a: i32, b: i32) { println!("{a} -- {b}"); }
fn print_bytes(p: &[u8], n: usize) { for b in p.iter().take(n) { print!("{b:02x}"); } println!(); }
fn main_wrapper(_argc: i32, _argv: *const *const u8) -> i32 {
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    0
}

fn main() {
    let _ = io::stdout().flush();
    let args: Vec<_> = std::env::args_os().collect();
    let argv: Vec<*const u8> = args.iter().map(|a| a.as_encoded_bytes().as_ptr()).collect();
    let _ = main_wrapper(args.len() as i32, argv.as_ptr());
}

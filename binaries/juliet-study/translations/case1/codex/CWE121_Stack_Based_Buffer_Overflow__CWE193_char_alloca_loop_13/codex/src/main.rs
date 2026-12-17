use std::io::{self, Write};

fn fun_0010131e(s: Option<&str>) { if let Some(s) = s { println!("{s}"); } }

// Safe Rust preserves the recovered copy loop's 37-byte destination and 11-byte source.
// Indexing is bounds-checked, so an accidental overrun would panic rather than corrupt memory.
fn fun_001011d9() {
    let source = *b"AAAAAAAAAA\0";
    let mut destination = [0u8; 37];
    for i in 0..=source[..10].len() { destination[i] = source[i]; }
    let text = std::str::from_utf8(&destination[..10]).unwrap();
    fun_0010131e(Some(text));
}

fn fun_001012cf() -> i32 {
    let _ = io::stdout().flush();
    fun_0010131e(Some("Calling bad()..."));
    fun_001011d9();
    fun_0010131e(Some("Finished bad()"));
    0
}

fn fun_00101020() {}
fn fun_00101120() {}
fn fun_00101150() {}
fn fini_0() {}
fn fun_00101340(_: i64) {}
fn fun_00101371(v: u32) { println!("{v}"); }
fn fun_00101398(v: i16) { println!("{v}"); }
fn fun_001013c3(v: f32) { println!("{v}"); }
fn fun_001013fa(v: i64) { println!("{v}"); }
fn fun_00101424(v: i64) { println!("{v}"); }
fn fun_0010144e(v: usize) { println!("{v}"); }
fn fun_00101478(v: i8) { println!("{:02x}", v); }
fn fun_001014a2(v: u32) { println!("{v}"); }
fn fun_001014d8(v: u32) { println!("{v}"); }
fn fun_001014ff(v: u8) { println!("{:02x}", v); }
fn fun_00101529(v: f64) { println!("{v}"); }
fn fun_00101556(v: &[u32; 2]) { println!("{} -- {}", v[0], v[1]); }
fn fun_00101588(v: &[u8]) { for b in v { print!("{b:02x}"); } println!(); }
fn fun_001015ea(_: &mut [u8], _: &[u8]) -> usize { 0 }
fn fun_001016ca(_: &mut [u8], _: &[u32]) -> usize { 0 }
fn fun_00101785() -> u64 { 1 }
fn fun_00101790() -> u64 { 0 }
fn fun_0010179b() -> i32 { 0 }
fn fun_001017b9() {}
fn fun_001017c0() {}
fn fun_001017c7() {}
fn fun_001017ce() {}
fn fun_001017d5() {}
fn fun_001017dc() {}
fn fun_001017e3() {}
fn fun_001017ea() {}
fn fun_001017f1() {}
fn fun_001017f8() {}
fn fun_001017ff() {}
fn fun_00101806() {}
fn fun_0010180d() {}
fn fun_00101814() {}
fn fun_0010181b() {}
fn fun_00101822() {}
fn fun_00101829() {}
fn fun_00101830() {}
fn dt_fini() {}

fn main() { std::process::exit(fun_001012cf()); }

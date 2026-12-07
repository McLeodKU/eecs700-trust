use std::io::{self, Write};

fn fun_001011f9() {
    let mut allocation = vec![0u8; 100];
    allocation.fill(0);
    drop(allocation);
    // The second free in the binary is represented as a no-op: safe Rust has no
    // valid operation corresponding to freeing the same allocation twice.
}

fn fun_001012a2(message: Option<&str>) { if let Some(s) = message { println!("{s}"); } }
fn fun_001012c4(_value: i64) {}
fn fun_001012f5(value: u32) { println!("{value}"); }
fn fun_0010131c(value: i16) { println!("{value}"); }
fn fun_00101347(value: f32) { println!("{value}"); }
fn fun_0010137e(value: i64) { println!("{value}"); }
fn fun_001013a8(value: i64) { println!("{value}"); }
fn fun_001013d2(value: usize) { println!("{value}"); }
fn fun_001013fc(value: i8) { println!("{value:02x}"); }
fn fun_00101426(value: u32) { println!("{value}"); }
fn fun_0010145c(value: u32) { println!("{value}"); }
fn fun_00101483(value: u8) { println!("{value:02x}"); }
fn fun_001014ad(value: f64) { println!("{value}"); }
fn fun_001014da(values: &[u32; 2]) { println!("{} -- {}", values[0], values[1]); }
fn fun_0010150c(bytes: &[u8]) { for b in bytes { print!("{b:02x}"); } println!(); let _ = io::stdout().flush(); }
fn fun_0010156e(_out: &mut [u8], _limit: usize, _input: &[u8]) -> usize { 0 }
fn fun_0010164e(_out: &mut [u8], _limit: usize, _input: &[u32]) -> usize { 0 }
fn fun_00101709() -> u64 { 1 }
fn fun_00101714() -> u64 { 0 }
fn fun_0010171f() -> i32 { 0 }

fn fun_00101020() {}
fn fun_00101140() {}
fn fun_00101170() {}
fn fini_0() {}
fn init_0() {}
fn fun_0010173d() {}
fn fun_00101744() {}
fn fun_0010174b() {}
fn fun_00101752() {}
fn fun_00101759() {}
fn fun_00101760() {}
fn fun_00101767() {}
fn fun_0010176e() {}
fn fun_00101775() {}
fn fun_0010177c() {}
fn fun_00101783() {}
fn fun_0010178a() {}
fn fun_00101791() {}
fn fun_00101798() {}
fn fun_0010179f() {}
fn fun_001017a6() {}
fn fun_001017ad() {}
fn fun_001017b4() {}
fn dt_fini() {}

fn fun_00101253() -> i32 {
    fun_001012a2(Some("Calling bad()..."));
    fun_001011f9();
    fun_001012a2(Some("Finished bad()"));
    0
}

fn main() { let _ = fun_00101253(); }

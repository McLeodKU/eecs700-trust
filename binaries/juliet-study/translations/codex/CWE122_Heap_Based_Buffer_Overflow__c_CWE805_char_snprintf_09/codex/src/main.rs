use std::time::{SystemTime, UNIX_EPOCH};

fn main() { let _ = FUN_001012b2(); }

fn FUN_001012b2() -> i32 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    FUN_00101301("Calling bad()...");
    FUN_00101219();
    FUN_00101301("Finished bad()");
    0
}

fn FUN_00101219() {
    let source = [b'C'; 99];
    let mut destination = vec![0_u8; 50];
    // The binary passes 100 to snprintf despite allocating only 50 bytes.
    // Safe Rust bounds the copy to the destination and reserves its NUL byte.
    let copy_len = source.len().min(destination.len().saturating_sub(1));
    destination[..copy_len].copy_from_slice(&source[..copy_len]);
    let text = String::from_utf8_lossy(&destination[..copy_len]);
    FUN_00101301(&text);
}

fn FUN_00101301(value: &str) { if !value.is_empty() { println!("{value}"); } }
fn FUN_00101323(_value: i64) {}
fn FUN_00101354(value: u32) { println!("{value}"); }
fn FUN_0010137b(value: i16) { println!("{value}"); }
fn FUN_001013a6(value: f32) { println!("{value}"); }
fn FUN_001013dd(value: i64) { println!("{value}"); }
fn FUN_00101407(value: i64) { println!("{value}"); }
fn FUN_00101431(value: u64) { println!("{value}"); }
fn FUN_0010145b(value: i8) { println!("{:02x}", value as u8); }
fn FUN_00101485(value: u32) { println!("{value}"); }
fn FUN_001014bb(value: u32) { println!("{value}"); }
fn FUN_001014e2(value: u8) { println!("{value:02x}"); }
fn FUN_0010150c(value: f64) { println!("{value}"); }
fn FUN_00101539(value: &[u32; 2]) { println!("{} -- {}", value[0], value[1]); }
fn FUN_0010156b(value: &[u8]) { for byte in value { print!("{byte:02x}"); } println!(); }
fn FUN_001015cd(_destination: &mut [u8], _limit: usize, _source: &[u8]) -> usize { 0 }
fn FUN_001016ad(_destination: &mut [u8], _limit: usize, _source: &[u32]) -> usize { 0 }
fn FUN_00101768() -> u64 { 1 }
fn FUN_00101773() -> u64 { 0 }
fn FUN_0010177e() -> i32 { 0 }
fn FUN_0010179c() {}
fn FUN_001017a3() {}
fn FUN_001017aa() {}
fn FUN_001017b1() {}
fn FUN_001017b8() {}
fn FUN_001017bf() {}
fn FUN_001017c6() {}
fn FUN_001017cd() {}
fn FUN_001017d4() {}
fn FUN_001017db() {}
fn FUN_001017e2() {}
fn FUN_001017e9() {}
fn FUN_001017f0() {}
fn FUN_001017f7() {}
fn FUN_001017fe() {}
fn FUN_00101805() {}
fn FUN_0010180c() {}
fn FUN_00101813() {}
fn _DT_INIT() {}
fn FUN_00101020() {}
fn entry(_param_1: u64, _param_2: u64) {}
fn FUN_00101160() {}
fn FUN_00101190() {}
fn _FINI_0() {}
fn _DT_FINI() {}

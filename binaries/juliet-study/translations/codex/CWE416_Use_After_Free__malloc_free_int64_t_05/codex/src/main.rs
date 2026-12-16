#![allow(non_snake_case, dead_code, unused_variables)]

fn _DT_INIT() {}
fn FUN_00101020() {}
fn entry(_param_1: usize, _param_2: usize) { FUN_0010128a(); }
fn FUN_00101140() {}
fn FUN_00101170() {}
fn _FINI_0() {}
fn FUN_001011f9() {
    let mut allocation = vec![5_i64; 100];
    let first = allocation[0];
    allocation.clear();
    drop(allocation);
    FUN_001013df(first);
}
fn FUN_0010128a() -> i64 {
    FUN_001012d9("Calling bad()...");
    FUN_001011f9();
    FUN_001012d9("Finished bad()");
    0
}
fn FUN_001012d9(param_1: &str) { if !param_1.is_empty() { println!("{param_1}"); } }
fn FUN_001012fb(_param_1: i64) {}
fn FUN_0010132c(param_1: u32) { println!("{param_1}"); }
fn FUN_00101353(param_1: i16) { println!("{param_1}"); }
fn FUN_0010137e(param_1: f32) { println!("{param_1}"); }
fn FUN_001013b5(param_1: i64) { println!("{param_1}"); }
fn FUN_001013df(param_1: i64) { println!("{param_1}"); }
fn FUN_00101409(param_1: usize) { println!("{param_1}"); }
fn FUN_00101433(param_1: i8) { println!("{:02x}", param_1 as u8); }
fn FUN_0010145d(_param_1: u32) {}
fn FUN_00101493(param_1: u32) { println!("{param_1}"); }
fn FUN_001014ba(param_1: u8) { println!("{:02x}", param_1); }
fn FUN_001014e4(param_1: f64) { println!("{param_1}"); }
fn FUN_00101511(param_1: &[u32; 2]) { println!("{} -- {}", param_1[0], param_1[1]); }
fn FUN_00101543(param_1: &[u8], param_2: usize) {
    for byte in param_1.iter().take(param_2) { print!("{:02x}", byte); }
    println!();
}
fn FUN_001015a5(param_1: &mut [u8], param_2: usize, param_3: &[u8]) -> usize {
    let mut i = 0;
    while i < param_2 && i * 2 + 1 < param_3.len() {
        let pair = &param_3[i * 2..i * 2 + 2];
        let text = std::str::from_utf8(pair).unwrap_or("");
        match u8::from_str_radix(text, 16) {
            Ok(value) => { if i < param_1.len() { param_1[i] = value; } i += 1; }
            Err(_) => break,
        }
    }
    i
}
fn FUN_00101685(param_1: &mut [u8], param_2: usize, param_3: &[u32]) -> usize {
    let mut i = 0;
    while i < param_2 && i < param_3.len() {
        let value = param_3[i];
        if value > 0xffff { break; }
        let bytes = [(value >> 8) as u8, value as u8];
        match std::str::from_utf8(&bytes).ok().and_then(|s| u8::from_str_radix(s, 16).ok()) {
            Some(byte) => { if i < param_1.len() { param_1[i] = byte; } i += 1; }
            None => break,
        }
    }
    i
}
fn FUN_00101740() -> u64 { 1 }
fn FUN_0010174b() -> u64 { 0 }
fn FUN_00101756() -> i32 { 0 }
fn FUN_00101774() {}
fn FUN_0010177b() {}
fn FUN_00101782() {}
fn FUN_00101789() {}
fn FUN_00101790() {}
fn FUN_00101797() {}
fn FUN_0010179e() {}
fn FUN_001017a5() {}
fn FUN_001017ac() {}
fn FUN_001017b3() {}
fn FUN_001017ba() {}
fn FUN_001017c1() {}
fn FUN_001017c8() {}
fn FUN_001017cf() {}
fn FUN_001017d6() {}
fn FUN_001017dd() {}
fn FUN_001017e4() {}
fn FUN_001017eb() {}
fn _DT_FINI() {}
fn main() { entry(0, 0); }


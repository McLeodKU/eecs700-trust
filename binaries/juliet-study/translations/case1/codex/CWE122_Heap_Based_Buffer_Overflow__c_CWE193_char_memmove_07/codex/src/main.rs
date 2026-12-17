use std::time::{SystemTime, UNIX_EPOCH};

static DAT_00104088: u32 = 5;

fn _DT_INIT() {}
fn FUN_00101020() {}
fn entry(_param_1: usize, _param_2: usize) -> ! { std::process::exit(FUN_001012a6() as i32); }
fn FUN_00101160() {}
fn FUN_00101190() {}
fn _FINI_0() {}
fn FUN_00101219() {
    let mut local_10 = if DAT_00104088 == 5 { vec![0u8; 10] } else { Vec::new() };
    if DAT_00104088 == 5 && local_10.len() != 10 { std::process::exit(-1); }
    let local_1b = *b"AAAAAAAAAA\0";
    let copy_len = local_1b.len();
    // The binary requests 11 bytes into a 10-byte allocation. Safe Rust bounds checks
    // turn this into a panic instead of performing the overflow.
    local_10[..copy_len].copy_from_slice(&local_1b);
    FUN_001012f5(std::str::from_utf8(&local_10[..10]).unwrap_or(""));
}
fn FUN_001012a6() -> u64 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as u32;
    FUN_001012f5("Calling bad()...");
    FUN_00101219();
    FUN_001012f5("Finished bad()");
    0
}
fn FUN_001012f5(param_1: &str) { if !param_1.is_empty() { println!("{param_1}"); } }
fn FUN_00101317(_param_1: *const u16) {}
fn FUN_00101348(param_1: u32) { println!("{param_1}"); }
fn FUN_0010136f(param_1: i16) { println!("{param_1}"); }
fn FUN_0010139a(param_1: f32) { println!("{param_1:.6}"); }
fn FUN_001013d1(param_1: i64) { println!("{param_1}"); }
fn FUN_001013fb(param_1: i64) { println!("{param_1}"); }
fn FUN_00101425(param_1: usize) { println!("{param_1}"); }
fn FUN_0010144f(param_1: i8) { println!("{:02x}", param_1 as u8); }
fn FUN_00101479(param_1: u32) { println!("{param_1}"); }
fn FUN_001014af(param_1: u32) { println!("{param_1}"); }
fn FUN_001014d6(param_1: u8) { println!("{param_1:02x}"); }
fn FUN_00101500(param_1: f64) { println!("{param_1}"); }
fn FUN_0010152d(param_1: &[u32; 2]) { println!("{} -- {}", param_1[0], param_1[1]); }
fn FUN_0010155f(param_1: &[u8]) { for byte in param_1 { print!("{byte:02x}"); } println!(); }
fn FUN_001015c1(param_1: &mut [u8], param_2: usize, param_3: &[u8]) -> usize {
    let mut i = 0;
    while i < param_2 {
        let pair = i.saturating_mul(2);
        if pair + 1 >= param_3.len() || !param_3[pair].is_ascii_hexdigit() || !param_3[pair + 1].is_ascii_hexdigit() { break; }
        let text = std::str::from_utf8(&param_3[pair..pair + 2]).unwrap_or("");
        if let Ok(value) = u8::from_str_radix(text, 16) {
            if i < param_1.len() { param_1[i] = value; } else { break; }
        }
        i += 1;
    }
    i
}
fn FUN_001016a1(param_1: &mut [u8], param_2: usize, param_3: &[u32]) -> usize {
    let mut i = 0;
    while i < param_2 {
        let pair = i.saturating_mul(2);
        if pair + 1 >= param_3.len() ||
           !char::from_u32(param_3[pair]).is_some_and(|c| c.is_ascii_hexdigit()) ||
           !char::from_u32(param_3[pair + 1]).is_some_and(|c| c.is_ascii_hexdigit()) { break; }
        let a = char::from_u32(param_3[pair]).unwrap();
        let b = char::from_u32(param_3[pair + 1]).unwrap();
        let text = format!("{a}{b}");
        if let Ok(value) = u8::from_str_radix(&text, 16) {
            if i < param_1.len() { param_1[i] = value; } else { break; }
        }
        i += 1;
    }
    i
}
fn FUN_0010175c() -> u64 { 1 }
fn FUN_00101767() -> u64 { 0 }
fn FUN_00101772() -> i32 { 0 }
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
fn FUN_001017f2() {}
fn FUN_001017f9() {}
fn FUN_00101800() {}
fn FUN_00101807() {}
fn _DT_FINI() {}

fn main() { let _ = FUN_001012a6(); }


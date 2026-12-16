use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

fn c_atoi(s: &[u8]) -> i32 {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() { i += 1; }
    let mut sign = 1i32;
    if i < s.len() && s[i] == b'-' { sign = -1; i += 1; }
    else if i < s.len() && s[i] == b'+' { i += 1; }
    let mut n = 0i32;
    while i < s.len() && s[i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add((s[i] - b'0') as i32);
        i += 1;
    }
    n.saturating_mul(sign)
}

fn fun_0010138c(s: &str) { if !s.is_empty() { println!("{s}"); } }
fn fun_001013df(value: i32) { println!("{value}"); }

// 0x00101219: reads at most 13 input bytes, allocates ten i32 elements,
// then indexes the allocation using the parsed input.
fn fun_00101219() {
    let mut input = [0u8; 14];
    let mut stdin = io::stdin();
    let count = stdin.read(&mut input).unwrap_or(0).min(13);
    let index = c_atoi(&input[..count]);
    let mut array = vec![0i32; 10];
    if index < 0 {
        fun_0010138c("ERROR: Array index is negative.");
    } else {
        // Safe Rust preserves the source operation's bounds-check behavior.
        array[index as usize] = 1;
        for value in array.iter().take(10) { fun_001013df(*value); }
    }
}

fn fun_0010133d(_argc: i32, _argv: usize) {
    fun_0010138c("Calling bad()...");
    fun_00101219();
    fun_0010138c("Finished bad()");
}

fn fun_00101000() {}
fn fun_00101020() {}
fn entry() { fun_0010133d(0, 0); }
fn fun_00101160() {}
fn fun_00101190() {}
fn fun_001011d0() {}
fn fun_001018a8() {}

fn fun_001013ae(s: &str) { if !s.is_empty() { print!("{s}"); } }
fn fun_00101406(v: i32) { println!("{v}"); }
fn fun_00101431(v: f32) { println!("{v}"); }
fn fun_00101468(v: i64) { println!("{v}"); }
fn fun_00101492(v: i64) { println!("{v}"); }
fn fun_001014bc(v: i64) { println!("{v}"); }
fn fun_001014e6(v: i32) { println!("{v:02x}"); }
fn fun_00101510(v: i32) { println!("{v} -- 0"); }
fn fun_00101546(v: i32) { println!("{v}"); }
fn fun_0010156d(v: i32) { println!("{v:02x}"); }
fn fun_00101597(v: f64) { println!("{v}"); }
fn fun_001015c4(v: &[i32; 2]) { println!("{} -- {}", v[0], v[1]); }
fn fun_001015f6(v: &[u8]) { for b in v { print!("{b:02x}"); } println!(); }
fn fun_00101658(_out: &mut [u8], _len: usize, _src: &[u8]) -> usize { 0 }
fn fun_00101738(_out: &mut [u8], _len: usize, _src: &[u8]) -> usize { 0 }
fn fun_001017f3() -> i32 { 1 }
fn fun_001017fe() -> i32 { 0 }
fn fun_00101809() -> i32 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos() as i32 & 1
}
fn fun_00101827() {}
fn fun_0010182e() {}
fn fun_00101835() {}
fn fun_0010183c() {}
fn fun_00101843() {}
fn fun_0010184a() {}
fn fun_00101851() {}
fn fun_00101858() {}
fn fun_0010185f() {}
fn fun_00101866() {}
fn fun_0010186d() {}
fn fun_00101874() {}
fn fun_0010187b() {}
fn fun_00101882() {}
fn fun_00101889() {}
fn fun_00101890() {}
fn fun_00101897() {}
fn fun_0010189e() {}

fn main() { entry(); }


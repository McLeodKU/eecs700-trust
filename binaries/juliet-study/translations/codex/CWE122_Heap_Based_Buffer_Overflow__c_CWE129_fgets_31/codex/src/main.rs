use std::io::{self, Read};

fn fun_0010138c(message: Option<&str>) { if let Some(s) = message { println!("{s}"); } }
fn fun_001013df(value: u32) { println!("{value}"); }

// Recovered FUN_00101219. The original allocates 0x28 bytes (10 i32 values)
// and writes at the user-selected index. Safe Rust retains the indexed write;
// an out-of-range index therefore panics instead of corrupting the heap.
fn fun_00101219() {
    let mut input = [0u8; 14];
    let mut stdin = io::stdin();
    let n = stdin.read(&mut input).unwrap_or(0).min(13);
    let text = String::from_utf8_lossy(&input[..n]);
    let index = text.trim().parse::<i32>().unwrap_or(-1);
    let mut values = vec![0i32; 10]; // binary malloc(0x28)
    if index < 0 {
        fun_0010138c(Some("ERROR: Array index is negative."));
    } else {
        values[index as usize] = 1;
        for value in values { fun_001013df(value as u32); }
    }
}

fn fun_0010133d() -> i32 {
    fun_0010138c(Some("Calling bad()..."));
    fun_00101219();
    fun_0010138c(Some("Finished bad()"));
    0
}

fn fun_001013ae(value: Option<&str>) { if let Some(s) = value { println!("{s}"); } }
fn fun_00101406(value: i16) { println!("{value}"); }
fn fun_00101431(value: f32) { println!("{value}"); }
fn fun_00101468(value: i64) { println!("{value}"); }
fn fun_00101492(value: i64) { println!("{value}"); }
fn fun_001014bc(value: usize) { println!("{value}"); }
fn fun_001014e6(value: i8) { println!("{value:02x}"); }
fn fun_00101510(value: u32) { println!("{value}"); }
fn fun_00101546(value: u32) { println!("{value}"); }
fn fun_0010156d(value: u8) { println!("{value:02x}"); }
fn fun_00101597(value: f64) { println!("{value}"); }
fn fun_001015c4(values: &[u32; 2]) { println!("{} -- {}", values[0], values[1]); }
fn fun_001015f6(bytes: &[u8]) { for b in bytes { print!("{b:02x}"); } println!(); }
fn fun_00101658(output: &mut [u8], input: &[u8]) -> usize {
    let mut count = 0;
    while count < output.len() && count * 2 + 1 < input.len() {
        let pair = &input[count * 2..count * 2 + 2];
        let Ok(s) = std::str::from_utf8(pair) else { break };
        let Ok(value) = u8::from_str_radix(s, 16) else { break };
        output[count] = value; count += 1;
    }
    count
}
fn fun_00101738(output: &mut [u8], input: &[char]) -> usize {
    let mut count = 0;
    while count < output.len() && count * 2 + 1 < input.len() {
        let hi = input[count * 2].to_digit(16); let lo = input[count * 2 + 1].to_digit(16);
        let (Some(hi), Some(lo)) = (hi, lo) else { break };
        output[count] = ((hi << 4) | lo) as u8; count += 1;
    }
    count
}
fn fun_001017f3() -> u64 { 1 }
fn fun_001017fe() -> u64 { 0 }
fn fun_00101809() -> i32 { 0 }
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
fn fun_00101160() {}
fn fun_00101190() {}
fn fun_00101020() {}
fn dt_init() {}
fn fini_0() {}
fn dt_fini() {}

fn main() { std::process::exit(fun_0010133d()); }

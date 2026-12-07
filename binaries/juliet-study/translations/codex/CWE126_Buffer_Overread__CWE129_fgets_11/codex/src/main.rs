use std::io::{self, Read};

fn _dt_init() {}
fn fun_00101020() {}
fn fun_00101130() {}
fn fun_00101160() {}
fn fini_0() {}
fn fun_00101786() {}
fn fun_0010178d() {}
fn fun_00101794() {}
fn fun_0010179b() {}
fn fun_001017a2() {}
fn fun_001017a9() {}
fn fun_001017b0() {}
fn fun_001017b7() {}
fn fun_001017be() {}
fn fun_001017c5() {}
fn fun_001017cc() {}
fn fun_001017d3() {}
fn fun_001017da() {}
fn fun_001017e1() {}
fn fun_001017e8() {}
fn fun_001017ef() {}
fn fun_001017f6() {}
fn fun_001017fd() {}
fn dt_fini() {}

fn fun_001012eb(message: &str) {
    println!("{message}");
}

fn fun_0010130d(value: &str) {
    println!("{value}");
}

fn fun_0010133e(value: u32) {
    println!("{value}");
}

fn fun_00101365(value: i16) {
    println!("{value}");
}

fn fun_00101390(value: f32) {
    println!("{value}");
}

fn fun_001013c7(value: i64) {
    println!("{value}");
}

fn fun_001013f1(value: i64) {
    println!("{value}");
}

fn fun_0010141b(value: u64) {
    println!("{value}");
}

fn fun_00101445(value: i8) {
    println!("{:02x}", value as u8);
}

fn fun_0010146f(value: char) {
    println!("{value}");
}

fn fun_001014a5(value: u32) {
    println!("{value}");
}

fn fun_001014cc(value: u8) {
    println!("{:02x}", value);
}

fn fun_001014f6(value: f64) {
    println!("{value}");
}

fn fun_00101523(values: &[u32; 2]) {
    println!("{} -- {}", values[0], values[1]);
}

fn fun_00101555(bytes: &[u8], start: usize, count: usize) {
    for offset in 0..count {
        print!("{:02x}", bytes[start + offset]);
    }
    println!();
}

fn fun_001015b7(output: &mut [u8], input: &[u8]) -> usize {
    let mut count = 0;
    while count < output.len() && count.saturating_mul(2).saturating_add(1) < input.len() {
        let pair = &input[count * 2..count * 2 + 2];
        let text = std::str::from_utf8(pair).unwrap_or("");
        let Some(value) = u8::from_str_radix(text, 16).ok() else { break };
        output[count] = value;
        count += 1;
    }
    count
}

fn fun_00101697(output: &mut [u8], input: &[u32]) -> usize {
    let mut count = 0;
    while count < output.len() && count < input.len() {
        let value = input[count];
        if !char::from_u32(value).is_some_and(|c| c.is_ascii_hexdigit()) {
            break;
        }
        output[count] = value as u8;
        count += 1;
    }
    count
}

fn fun_00101752() -> u64 { 1 }
fn fun_0010175d() -> u64 { 0 }
fn fun_00101768() -> i32 { 0 }

fn fun_001011e9() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("stdin read failed");
    let mut index = -1i32;
    if fun_00101752() != 0 {
        let line = input.lines().next().unwrap_or("");
        index = line.trim().parse::<i32>().unwrap_or(0);
    }
    if fun_00101752() != 0 {
        let array = [0i32; 4];
        if index < 0 {
            fun_001012eb("ERROR: Array index is negative");
        } else {
            // Safe Rust bounds checking naturally turns the original overread into a panic.
            fun_0010133e(array[index as usize] as u32);
        }
    }
}

fn fun_0010129c() -> i32 {
    fun_001012eb("Calling bad()...");
    fun_001011e9();
    fun_001012eb("Finished bad()");
    0
}

fn main() {
    _dt_init();
    let _ = fun_0010129c();
    dt_fini();
}

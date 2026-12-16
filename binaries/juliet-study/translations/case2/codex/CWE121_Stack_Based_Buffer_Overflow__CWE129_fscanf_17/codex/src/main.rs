use std::io::{self, Read};

#[allow(dead_code)]
fn print_string(value: &str) { println!("{value}"); }
#[allow(dead_code)]
fn print_wide_string(value: &str) { println!("{value}"); }
#[allow(dead_code)]
fn print_int(value: i32) { println!("{value}"); }
#[allow(dead_code)]
fn print_short(value: i16) { println!("{value}"); }
#[allow(dead_code)]
fn print_float(value: f32) { println!("{value}"); }
#[allow(dead_code)]
fn print_long(value: i64) { println!("{value}"); }
#[allow(dead_code)]
fn print_char(value: i8) { println!("{value}"); }
#[allow(dead_code)]
fn print_uchar(value: u8) { println!("{value}"); }
#[allow(dead_code)]
fn print_double(value: f64) { println!("{value}"); }
#[allow(dead_code)]
fn print_struct(value: &[i32; 2]) { println!("{} -- {}", value[0], value[1]); }
#[allow(dead_code)]
fn print_bytes(value: &[u8]) {
    for byte in value { println!("{byte:02x}"); }
    print_string(" ");
}

fn bad() {
    let mut input = String::new();
    let _ = io::stdin().read_to_string(&mut input);
    let mut index: i32 = -1;
    if let Some(token) = input.split_whitespace().next() {
        if let Ok(parsed) = token.parse::<i32>() { index = parsed; }
    }
    let mut buffer = [0i32; 10];
    if index < 0 {
        print_string("ERROR: Array index is negative.");
    } else {
        // The binary omits the upper-bound check. Safe Rust retains indexing,
        // so index >= 10 panics instead of corrupting adjacent stack memory.
        buffer[index as usize] = 1;
    }
    for value in buffer { print_int(value); }
}

fn main() {
    print_string("Calling bad()...");
    bad();
    print_string("Finished bad()");
}


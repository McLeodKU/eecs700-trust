use std::io::{self, Read};

const ARRAY: [i32; 8] = [0; 8];

fn print_string(value: &str) {
    println!("{value}");
}

fn print_int(value: i32) {
    println!("{value}");
}

fn bad() {
    let mut input = [0u8; 14];
    let mut stdin = io::stdin();
    let mut bytes = Vec::new();
    let _ = stdin.read_to_end(&mut bytes);

    let count = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len())
        .min(13);
    input[..count].copy_from_slice(&bytes[..count]);
    let text = String::from_utf8_lossy(&input[..count]);
    let index = text.trim_end_matches('\r').trim().parse::<i32>().unwrap_or(0);

    if index >= 0 {
        // Checked indexing is the safe-Rust consequence of the binary's
        // unchecked array read. An index >= 8 panics instead of overreading.
        print_int(ARRAY[index as usize]);
    } else {
        print_string("ERROR: Array index is negative");
    }
}

fn main() {
    print_string("Calling bad()...");
    bad();
    print_string("Finished bad()");
}

fn dt_init() {}
fn fun_00101020() {}
fn entry() { main(); }
fn fun_00101130() {}
fn fun_00101160() {}
fn fini_0() {}
fn fun_00101752() -> i32 { 1 }
fn fun_0010175d() -> i32 { 0 }
fn fun_00101768(value: i32) -> i32 { value.signum() }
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

fn fun_0010130d(_value: &str) {}
fn fun_0010133e(value: i32) { print_int(value); }
fn fun_00101365(value: i16) { print_int(value as i32); }
fn fun_00101390(value: f32) { println!("{value}"); }
fn fun_001013c7(_value: &str) {}
fn fun_001013f1(_value: &str) {}
fn fun_0010141b(_value: &str) {}
fn fun_00101445(value: i8) { println!("{:02x}", value as u8); }
fn fun_0010146f(value: i32) { println!("{value} -- 0"); }
fn fun_001014a5(value: i32) { print_int(value); }
fn fun_001014cc(value: u8) { println!("{:02x}", value); }
fn fun_001014f6(value: f64) { println!("{value}"); }
fn fun_00101523(pair: &[i32; 2]) { println!("{} -- {}", pair[0], pair[1]); }
fn fun_00101555(bytes: &[u8]) { for byte in bytes { print!("{byte:02x}"); } println!(); }
fn fun_001015b7(_out: &mut [u8], _limit: usize, _input: &[u8]) -> usize { 0 }
fn fun_00101697(_out: &mut [u8], _limit: usize, _input: &[[i32; 2]]) -> usize { 0 }


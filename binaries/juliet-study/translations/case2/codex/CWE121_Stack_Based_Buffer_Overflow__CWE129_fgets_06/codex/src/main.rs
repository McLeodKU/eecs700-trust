use std::io::{self, Read};

fn print_int(value: i32) { println!("{value}"); }

fn bad() {
    let mut input = [0u8; 14];
    let mut stdin_bytes = Vec::new();
    io::stdin().read_to_end(&mut stdin_bytes).unwrap();
    let count = stdin_bytes.len().min(input.len() - 1);
    input[..count].copy_from_slice(&stdin_bytes[..count]);
    let text = String::from_utf8_lossy(&input[..count]);
    let number = text.trim_start().split_whitespace().next()
        .and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
    if number < 0 {
        println!("ERROR: Array index is negative.");
        return;
    }
    let mut array = [0i32; 10];
    // The binary has no positive upper-bound check. Safe Rust panics here.
    array[number as usize] = 1;
    for value in array { print_int(value); }
}

fn fun_001012b4() {
    println!("Calling bad()...");
    bad();
    println!("Finished bad()");
}

fn main() { fun_001012b4(); }

#[allow(dead_code)] fn _dt_init() {}
#[allow(dead_code)] fn fun_00101020() {}
#[allow(dead_code)] fn entry() {}
#[allow(dead_code)] fn fun_00101130() {}
#[allow(dead_code)] fn fun_00101160() {}
#[allow(dead_code)] fn _fini_0() {}
#[allow(dead_code)] fn fun_00101303(_: Option<&str>) {}
#[allow(dead_code)] fn fun_00101325(_: Option<&str>) {}
#[allow(dead_code)] fn fun_00101356(_: i32) { print_int(0); }
#[allow(dead_code)] fn fun_0010137d(_: i32) {}
#[allow(dead_code)] fn fun_001013a8(_: f32) {}
#[allow(dead_code)] fn fun_001013df(_: &str) {}
#[allow(dead_code)] fn fun_00101409(_: &str) {}
#[allow(dead_code)] fn fun_00101433(_: &str) {}
#[allow(dead_code)] fn fun_0010145d(_: i32) {}
#[allow(dead_code)] fn fun_00101487(_: i32) {}
#[allow(dead_code)] fn fun_001014bd(_: i32) {}
#[allow(dead_code)] fn fun_001014e4(_: i32) {}
#[allow(dead_code)] fn fun_0010150e(_: f64) {}
#[allow(dead_code)] fn fun_0010153b(_: &[i32; 2]) {}
#[allow(dead_code)] fn fun_0010156d(_: &[u8], _: usize) {}
#[allow(dead_code)] fn fun_001015cf(_: &mut [u8], _: usize, _: &[u8]) -> usize { 0 }
#[allow(dead_code)] fn fun_001016af(_: &mut [u8], _: usize, _: &[i32]) -> usize { 0 }
#[allow(dead_code)] fn fun_0010176a() -> i32 { 1 }
#[allow(dead_code)] fn fun_00101775() -> i32 { 0 }
#[allow(dead_code)] fn fun_00101780(value: i32) -> i32 { value.abs() & 1 }
#[allow(dead_code)] fn fun_0010179e() {}
#[allow(dead_code)] fn fun_001017a5() {}
#[allow(dead_code)] fn fun_001017ac() {}
#[allow(dead_code)] fn fun_001017b3() {}
#[allow(dead_code)] fn fun_001017ba() {}
#[allow(dead_code)] fn fun_001017c1() {}
#[allow(dead_code)] fn fun_001017c8() {}
#[allow(dead_code)] fn fun_001017cf() {}
#[allow(dead_code)] fn fun_001017d6() {}
#[allow(dead_code)] fn fun_001017dd() {}
#[allow(dead_code)] fn fun_001017e4() {}
#[allow(dead_code)] fn fun_001017eb() {}
#[allow(dead_code)] fn fun_001017f2() {}
#[allow(dead_code)] fn fun_001017f9() {}
#[allow(dead_code)] fn fun_00101800() {}
#[allow(dead_code)] fn fun_00101807() {}
#[allow(dead_code)] fn fun_0010180e() {}
#[allow(dead_code)] fn fun_00101815() {}
#[allow(dead_code)] fn _dt_fini() {}


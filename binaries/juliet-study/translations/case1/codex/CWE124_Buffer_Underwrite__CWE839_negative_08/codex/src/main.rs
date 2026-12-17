use std::io::{self, Write};

fn fun_001011c9() -> i32 { 1 }
fn fun_001011d4() -> i32 { 0 }

fn fun_001012bb(message: Option<&str>) {
    if let Some(message) = message { println!("{message}"); }
}

fn fun_0010130e(value: u32) { println!("{value}"); }
fn fun_00101335(value: i16) { println!("{value}"); }
fn fun_00101360(value: f32) { println!("{value}"); }
fn fun_00101397(value: i64) { println!("{value}"); }
fn fun_001013c1(value: i64) { println!("{value}"); }
fn fun_001013eb(value: usize) { println!("{value}"); }
fn fun_00101415(value: i8) { println!("{value:02x}"); }
fn fun_0010143f(value: u32) { println!("{value}"); }
fn fun_00101475(value: u32) { println!("{value}"); }
fn fun_0010149c(value: u8) { println!("{value:02x}"); }
fn fun_001014c6(value: f64) { println!("{value}"); }

fn fun_001011df() {
    let mut local_38 = [0u32; 4];
    let local_c = if fun_001011c9() != 0 { -5i32 } else { -1i32 };
    if fun_001011c9() != 0 {
        if local_c >= 0 && (local_c as usize) < local_38.len() {
            local_38[local_c as usize] = 1;
        }
        // The binary writes local_c * 4 bytes before local_38 when local_c is -5.
        // Safe Rust cannot express that out-of-bounds write; the write is skipped.
        for index in 0..10 {
            fun_0010130e(*local_38.get(index).unwrap_or(&0));
        }
    } else {
        fun_001012bb(Some("ERROR: Array index is negative."));
    }
}

fn fun_0010126c() -> i32 {
    fun_001012bb(Some("Calling bad()..."));
    fun_001011df();
    fun_001012bb(Some("Finished bad()"));
    0
}

fn fun_00101525(bytes: &[u8]) {
    for byte in bytes { print!("{byte:02x}"); }
    println!();
}

fn fun_00101587(input: &str) -> Vec<u8> {
    input.as_bytes().chunks_exact(2)
        .take_while(|pair| pair.iter().all(|b| b.is_ascii_hexdigit()))
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0))
        .collect()
}

fn fun_00101667(input: &[u32]) -> Vec<u8> {
    input.chunks_exact(2)
        .take_while(|pair| pair.iter().all(|v| char::from_u32(*v).is_some_and(|c| c.is_ascii_hexdigit())))
        .map(|pair| {
            let hi = char::from_u32(pair[0]).unwrap_or('0');
            let lo = char::from_u32(pair[1]).unwrap_or('0');
            u8::from_str_radix(&format!("{hi}{lo}"), 16).unwrap_or(0)
        }).collect()
}

fn fun_00101722() -> i32 { 1 }
fn fun_0010172d() -> i32 { 0 }
fn fun_00101738() -> i32 { 0 }
fn fun_00101756() {}
fn fun_0010175d() {}
fn fun_00101764() {}
fn fun_0010176b() {}
fn fun_00101772() {}
fn fun_00101779() {}
fn fun_00101780() {}
fn fun_00101787() {}
fn fun_0010178e() {}
fn fun_00101795() {}
fn fun_0010179c() {}
fn fun_001017a3() {}
fn fun_001017aa() {}
fn fun_001017b1() {}
fn fun_001017b8() {}
fn fun_001017bf() {}
fn fun_001017c6() {}
fn fun_001017cd() {}

fn main() {
    let _ = io::stdout().flush();
    let _ = fun_0010126c();
}


#![allow(dead_code, non_snake_case, unused_variables)]

use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

fn _DT_INIT() {}
fn FUN_00101020() {}

// The binary's entry shim delegates to the C main function.
fn processEntry(_param_1: usize, _param_2: usize) -> ! {
    std::process::exit(FUN_00101292() as i32);
}

fn entry() -> ! {
    processEntry(0, 0)
}

fn FUN_00101140() {}
fn FUN_00101170() {}
fn _FINI_0() {}

fn FUN_001011f9() {
    // The binary requests 10 bytes but indexes the allocation as ten 32-bit
    // elements. A Vec<u32> preserves the indexed logical behavior while Rust
    // bounds checking prevents an out-of-bounds write.
    let local_48 = [0u8; 40];
    let mut local_10 = vec![0u8; 10];
    for local_18 in 0usize..10 {
        let offset = local_18 * 4;
        let value = &local_48[offset..offset + 4];
        local_10[offset..offset + 4].copy_from_slice(value);
    }
    FUN_00101334(u32::from_ne_bytes(local_10[0..4].try_into().unwrap()));
}

fn FUN_00101292() -> u64 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32).unwrap_or(0);
    FUN_001012e1("Calling bad()...");
    FUN_001011f9();
    FUN_001012e1("Finished bad()");
    0
}

fn FUN_001012e1(param_1: &str) {
    if !param_1.is_empty() { println!("{param_1}"); }
}
fn FUN_00101303(param_1: &str) { if !param_1.is_empty() { println!("{param_1}"); } }
fn FUN_00101334(param_1: u32) { println!("{param_1}"); }
fn FUN_0010135b(param_1: i16) { println!("{param_1}"); }
fn FUN_00101386(param_1: f32) { println!("{param_1}"); }
fn FUN_001013bd(param_1: i64) { println!("{param_1}"); }
fn FUN_001013e7(param_1: i64) { println!("{param_1}"); }
fn FUN_00101411(param_1: usize) { println!("{param_1}"); }
fn FUN_0010143b(param_1: i8) { println!("{:02x}", param_1 as u8); }
fn FUN_00101465(param_1: u32) { println!("{:x}", param_1); }
fn FUN_0010149b(param_1: u32) { println!("{param_1}"); }
fn FUN_001014c2(param_1: u8) { println!("{:02x}", param_1); }
fn FUN_001014ec(param_1: f64) { println!("{param_1}"); }
fn FUN_00101519(param_1: &[u32; 2]) { println!("{} -- {}", param_1[0], param_1[1]); }

fn FUN_0010154b(param_1: &[u8], param_2: usize) {
    let mut out = String::new();
    for i in 0..param_2 { out.push_str(&format!("{:02x}", param_1[i])); }
    println!("{out}");
}

fn FUN_001015ad(param_1: &mut [u8], param_2: usize, param_3: &[u8]) -> usize {
    let mut i = 0;
    while i < param_2 {
        let pair = param_3.get(i * 2..i * 2 + 2);
        let Some(pair) = pair else { break };
        if !pair.iter().all(|b| b.is_ascii_hexdigit()) { break; }
        let text = std::str::from_utf8(pair).unwrap_or("");
        let value = u8::from_str_radix(text, 16).unwrap_or(0);
        param_1[i] = value;
        i += 1;
    }
    i
}

fn FUN_0010168d(param_1: &mut [u8], param_2: usize, param_3: &[u32]) -> usize {
    let mut i = 0;
    while i < param_2 {
        let Some(&a) = param_3.get(i * 2) else { break };
        let Some(&b) = param_3.get(i * 2 + 1) else { break };
        if !char::from_u32(a).is_some_and(|c| c.is_ascii_hexdigit())
            || !char::from_u32(b).is_some_and(|c| c.is_ascii_hexdigit()) { break; }
        let text = [char::from_u32(a).unwrap(), char::from_u32(b).unwrap()];
        param_1[i] = u8::from_str_radix(&text.iter().collect::<String>(), 16).unwrap_or(0);
        i += 1;
    }
    i
}

fn FUN_00101748() -> u64 { 1 }
fn FUN_00101753() -> u64 { 0 }
fn FUN_0010175e() -> i32 { 0 }
fn FUN_0010177c() {}
fn FUN_00101783() {}
fn FUN_0010178a() {}
fn FUN_00101791() {}
fn FUN_00101798() {}
fn FUN_0010179f() {}
fn FUN_001017a6() {}
fn FUN_001017ad() {}
fn FUN_001017b4() {}
fn FUN_001017bb() {}
fn FUN_001017c2() {}
fn FUN_001017c9() {}
fn FUN_001017d0() {}
fn FUN_001017d7() {}
fn FUN_001017de() {}
fn FUN_001017e5() {}
fn FUN_001017ec() {}
fn FUN_001017f3() {}
fn _DT_FINI() {}

fn main() {
    let _ = io::stdout().flush();
    let _ = entry;
    let _ = processEntry;
    FUN_00101292();
}


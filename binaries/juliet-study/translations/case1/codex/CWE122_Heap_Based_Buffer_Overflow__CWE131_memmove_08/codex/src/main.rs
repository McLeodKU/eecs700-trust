use std::io::{self, Write};

fn _DT_INIT() {}
fn FUN_00101020() {}
fn entry() { FUN_001012a1(); }
fn FUN_00101150() {}
fn FUN_00101180() {}
fn _FINI_0() {}
fn FUN_00101209() -> u64 { 1 }
fn FUN_00101214() -> u64 { 0 }

fn FUN_0010121f() {
    let mut local_10 = if FUN_00101209() != 0 { vec![0u8; 10] } else { Vec::new() };
    if local_10.is_empty() { std::process::exit(-1); }
    let local_38 = [0u8; 16];
    let local_28 = [0u8; 16];
    let local_18 = 0u64;
    let mut source = [0u8; 40];
    source[0..16].copy_from_slice(&local_38);
    source[16..32].copy_from_slice(&local_28);
    source[32..40].copy_from_slice(&local_18.to_ne_bytes());
    // Safe Rust rejects the original 40-byte-to-10-byte memmove with a panic.
    local_10.copy_from_slice(&source);
    FUN_00101343(u32::from_ne_bytes(local_10[0..4].try_into().unwrap()));
}

fn FUN_001012a1() {
    FUN_001012f0("Calling bad()...");
    FUN_0010121f();
    FUN_001012f0("Finished bad()");
}
fn FUN_001012f0(s: &str) { if !s.is_empty() { println!("{s}"); } }
fn FUN_00101312(_p: i64) {}
fn FUN_00101343(v: u32) { println!("{v}"); }
fn FUN_0010136a(v: i16) { println!("{v}"); }
fn FUN_00101395(v: f32) { println!("{v}"); }
fn FUN_001013cc(v: i64) { println!("{v}"); }
fn FUN_001013f6(v: i64) { println!("{v}"); }
fn FUN_00101420(v: u64) { println!("{v}"); }
fn FUN_0010144a(v: i8) { println!("{v:02x}"); }
fn FUN_00101474(v: u32) { println!("{v}"); }
fn FUN_001014aa(v: u32) { println!("{v}"); }
fn FUN_001014d1(v: u8) { println!("{v:02x}"); }
fn FUN_001014fb(v: f64) { println!("{v}"); }
fn FUN_00101528(v: &[u32; 2]) { println!("{} -- {}", v[0], v[1]); }
fn FUN_0010155a(v: &[u8]) { for b in v { print!("{b:02x}"); } println!(); }
fn FUN_001015bc(_dst: &mut [u8], _limit: usize, _src: &[u8]) -> usize { 0 }
fn FUN_0010169c(_dst: &mut [u8], _limit: usize, _src: &[u32]) -> usize { 0 }
fn FUN_00101757() -> u64 { 1 }
fn FUN_00101762() -> u64 { 0 }
fn FUN_0010176d() -> i32 { 0 }
fn FUN_0010178b() {}
fn FUN_00101792() {}
fn FUN_00101799() {}
fn FUN_001017a0() {}
fn FUN_001017a7() {}
fn FUN_001017ae() {}
fn FUN_001017b5() {}
fn FUN_001017bc() {}
fn FUN_001017c3() {}
fn FUN_001017ca() {}
fn FUN_001017d1() {}
fn FUN_001017d8() {}
fn FUN_001017df() {}
fn FUN_001017e6() {}
fn FUN_001017ed() {}
fn FUN_001017f4() {}
fn FUN_001017fb() {}
fn FUN_00101802() {}
fn _DT_FINI() {}

fn main() {
    let _ = io::stdout().flush();
    entry();
}

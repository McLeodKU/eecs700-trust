use std::time::{SystemTime, UNIX_EPOCH};

static mut DAT_00104060: u32 = 0;

fn fun_0010127f(param_1: Option<&str>) {
    if let Some(s) = param_1 { println!("{s}"); }
}

fn fun_001012d2(param_1: u32) { println!("{param_1}"); }

fn fun_001011c9() {
    // The binary reads a zero-initialized global here; the branch is therefore not taken.
    let value = 0u32;
    if value == 5 { fun_001012d2(value); }
}

fn fun_00101230() -> i32 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fun_0010127f(Some("Calling bad()..."));
    fun_001011c9();
    fun_0010127f(Some("Finished bad()"));
    0
}

fn fun_001012a1(param_1: Option<&str>) { if let Some(s) = param_1 { println!("{s}"); } }
fn fun_001012f9(param_1: i16) { println!("{param_1}"); }
fn fun_00101324(param_1: f32) { println!("{param_1:.6}"); }
fn fun_0010135b(param_1: i64) { println!("{param_1}"); }
fn fun_00101385(param_1: i64) { println!("{param_1}"); }
fn fun_001013af(param_1: usize) { println!("{param_1}"); }
fn fun_001013d9(param_1: i8) { println!("{:02x}", param_1 as u8); }
fn fun_00101403(param_1: u32) { println!("{param_1}"); }
fn fun_00101439(param_1: u32) { println!("{param_1}"); }
fn fun_00101460(param_1: u8) { println!("{param_1:02x}"); }
fn fun_0010148a(param_1: f64) { println!("{param_1}"); }
fn fun_001014b7(param_1: &[u32]) { println!("{} -- {}", param_1[0], param_1[1]); }

fn fun_001014e9(param_1: &[u8]) {
    for b in param_1 { print!("{b:02x}"); }
    println!();
}

fn fun_0010154b(output: &mut [u8], input: &[u8]) -> usize {
    let mut n = 0;
    while n < output.len() && n * 2 + 1 < input.len() {
        let hi = input[n * 2];
        let lo = input[n * 2 + 1];
        if !(hi as char).is_ascii_hexdigit() || !(lo as char).is_ascii_hexdigit() { break; }
        output[n] = (hex(hi) << 4) | hex(lo);
        n += 1;
    }
    n
}

fn fun_0010162b(output: &mut [u8], input: &[u32]) -> usize {
    let mut n = 0;
    while n < output.len() && n * 2 + 1 < input.len() {
        let hi = input[n * 2];
        let lo = input[n * 2 + 1];
        if !(hi as u8 as char).is_ascii_hexdigit() || !(lo as u8 as char).is_ascii_hexdigit() { break; }
        output[n] = (hex(hi as u8) << 4) | hex(lo as u8);
        n += 1;
    }
    n
}

fn hex(b: u8) -> u8 { match b { b'0'..=b'9' => b - b'0', b'a'..=b'f' => b - b'a' + 10, b'A'..=b'F' => b - b'A' + 10, _ => 0 } }
fn fun_001016e6() -> u64 { 1 }
fn fun_001016f1() -> u64 { 0 }
fn fun_001016fc() -> i32 { 0 }
fn fun_00101110() {}
fn fun_00101140() {}
fn fun_00101180() {}
fn fun_0010171a() {}
fn fun_00101721() {}
fn fun_00101728() {}
fn fun_0010172f() {}
fn fun_00101736() {}
fn fun_0010173d() {}
fn fun_00101744() {}
fn fun_0010174b() {}
fn fun_00101752() {}
fn fun_00101759() {}
fn fun_00101760() {}
fn fun_00101767() {}
fn fun_0010176e() {}
fn fun_00101775() {}
fn fun_0010177c() {}
fn fun_00101783() {}
fn fun_0010178a() {}
fn fun_00101791() {}

fn main() { std::process::exit(fun_00101230()); }

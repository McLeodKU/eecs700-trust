use std::time::{SystemTime, UNIX_EPOCH};

fn fun_00101309(s: Option<&str>) { if let Some(s) = s { println!("{s}"); } }
fn fun_0010132b(s: &[char]) { let text: String = s.iter().collect(); println!("{text}"); }

fn fun_001011e9() {
    // The C binary forms a pointer eight wchar_t elements before awStack_340 and
    // memcpy()s 400 bytes from it.  The equivalent safe representation uses the
    // initialized destination contents and cannot read before the source slice.
    let source = ['A'; 102];
    let mut destination = ['C'; 99];
    let safe_copy_len = destination.len().min(source.len());
    destination[..safe_copy_len].copy_from_slice(&source[..safe_copy_len]);
    fun_0010132b(&destination);
}

fn fun_001012ba() -> i32 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fun_00101309(Some("Calling bad()..."));
    fun_001011e9();
    fun_00101309(Some("Finished bad()"));
    0
}

fn fun_0010135c(v: u32) { println!("{v}"); }
fn fun_00101383(v: i16) { println!("{v}"); }
fn fun_001013ae(v: f32) { println!("{v:.6}"); }
fn fun_001013e5(v: i64) { println!("{v}"); }
fn fun_0010140f(v: i64) { println!("{v}"); }
fn fun_00101439(v: usize) { println!("{v}"); }
fn fun_00101463(v: i8) { println!("{:02x}", v as u8); }
fn fun_0010148d(v: u32) { println!("{v}"); }
fn fun_001014c3(v: u32) { println!("{v}"); }
fn fun_001014ea(v: u8) { println!("{v:02x}"); }
fn fun_00101514(v: f64) { println!("{v}"); }
fn fun_00101541(v: &[u32; 2]) { println!("{} -- {}", v[0], v[1]); }
fn fun_00101573(v: &[u8]) { for b in v { print!("{b:02x}"); } println!(); }
fn fun_001015d5(output: &mut [u8], input: &[u8]) -> usize { decode_hex(output, input) }
fn fun_001016b5(output: &mut [u8], input: &[char]) -> usize {
    let bytes: Vec<u8> = input.iter().map(|c| *c as u32 as u8).collect();
    decode_hex(output, &bytes)
}
fn decode_hex(output: &mut [u8], input: &[u8]) -> usize {
    let mut n = 0;
    while n < output.len() && n * 2 + 1 < input.len() {
        let (a, b) = (input[n * 2], input[n * 2 + 1]);
        let (Some(hi), Some(lo)) = (hex(a), hex(b)) else { break };
        output[n] = (hi << 4) | lo;
        n += 1;
    }
    n
}
fn hex(b: u8) -> Option<u8> { match b { b'0'..=b'9' => Some(b-b'0'), b'a'..=b'f' => Some(b-b'a'+10), b'A'..=b'F' => Some(b-b'A'+10), _ => None } }

fn fun_00101770() -> u64 { 1 }
fn fun_0010177b() -> u64 { 0 }
fn fun_00101786() -> i32 { 0 }
fn fun_00101130() {}
fn fun_00101160() {}
fn fun_00101020() {}
fn _dt_init() {}
fn _fini_0() {}
fn _dt_fini() {}
fn entry() {}

fn fun_001017a4() {} fn fun_001017ab() {} fn fun_001017b2() {} fn fun_001017b9() {}
fn fun_001017c0() {} fn fun_001017c7() {} fn fun_001017ce() {} fn fun_001017d5() {}
fn fun_001017dc() {} fn fun_001017e3() {} fn fun_001017ea() {} fn fun_001017f1() {}
fn fun_001017f8() {} fn fun_001017ff() {} fn fun_00101806() {} fn fun_0010180d() {}
fn fun_00101814() {} fn fun_0010181b() {}

fn main() { std::process::exit(fun_001012ba()); }

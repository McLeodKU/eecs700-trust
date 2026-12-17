use std::time::{SystemTime, UNIX_EPOCH};

fn _dt_init() {}
fn fun_00101020() { }
fn entry() -> ! { panic!("process entry is delegated to the runtime"); }
fn fun_00101130() {}
fn fun_00101160() {}
fn _fini_0() {}

fn fun_001011e9() {
    let mut aw_stack_340 = ['A' as u32; 102];
    aw_stack_340[99] = 0;
    let local_1a8 = ['C' as u32; 99];
    let _local_1c = 0u32;
    // The binary subtracts eight wchar_t elements from the buffer start.
    // Safe Rust rejects that underwrite instead of performing an out-of-bounds memcpy.
    let local_10 = 0usize.checked_sub(8).expect("buffer underwrite prevented by bounds check");
    let _ = (&mut aw_stack_340, &local_1a8, local_10);
    fun_00101332(&[]);
}

fn fun_001012c1() -> i32 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    fun_00101310("Calling bad()...");
    fun_001011e9();
    fun_00101310("Finished bad()");
    0
}
fn fun_00101310(s: &str) { println!("{s}"); }
fn fun_00101332(_s: &[u32]) { }
fn fun_00101363(v: u32) { println!("{v}"); }
fn fun_0010138a(v: i16) { println!("{v}"); }
fn fun_001013b5(v: f32) { println!("{v}"); }
fn fun_001013ec(v: i64) { println!("{v}"); }
fn fun_00101416(v: i64) { println!("{v}"); }
fn fun_00101440(v: usize) { println!("{v}"); }
fn fun_0010146a(v: i8) { println!("{v:02x}"); }
fn fun_00101494(v: u32) { println!("{v}"); }
fn fun_001014ca(v: u32) { println!("{v}"); }
fn fun_001014f1(v: u8) { println!("{v:02x}"); }
fn fun_0010151b(v: f64) { println!("{v}"); }
fn fun_00101548(v: &[u32; 2]) { println!("{} -- {}", v[0], v[1]); }
fn fun_0010157a(bytes: &[u8]) { for b in bytes { print!("{b:02x}"); } println!(); }
fn fun_001015dc(_out: &mut [u8], _input: &[u8]) -> usize { 0 }
fn fun_001016bc(_out: &mut [u8], _input: &[u32]) -> usize { 0 }
fn fun_00101777() -> u64 { 1 }
fn fun_00101782() -> u64 { 0 }
fn fun_0010178d() -> i32 { 0 }
fn fun_001017ab() {}
fn fun_001017b2() {}
fn fun_001017b9() {}
fn fun_001017c0() {}
fn fun_001017c7() {}
fn fun_001017ce() {}
fn fun_001017d5() {}
fn fun_001017dc() {}
fn fun_001017e3() {}
fn fun_001017ea() {}
fn fun_001017f1() {}
fn fun_001017f8() {}
fn fun_001017ff() {}
fn fun_00101806() {}
fn fun_0010180d() {}
fn fun_00101814() {}
fn fun_0010181b() {}
fn fun_00101822() {}
fn _dt_fini() {}

fn main() { std::process::exit(fun_001012c1()); }

use std::time::{SystemTime, UNIX_EPOCH};

fn fun_001012d7(value: Option<&str>) { if let Some(s) = value { println!("{s}"); } }

fn fun_00101209() {
    let mut buffer = vec![b'A'; 100];
    buffer[99] = 0;
    drop(buffer);
    // The original passes the freed allocation to puts. Safe Rust cannot retain
    // or dereference that dangling pointer, so the invalid use has no print.
    fun_001012d7(None);
}

fn fun_00101288() -> i32 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    fun_001012d7(Some("Calling bad()..."));
    fun_00101209();
    fun_001012d7(Some("Finished bad()"));
    0
}

fn fun_00101020() {}
fn entry(_param_1: usize, _param_2: usize) -> ! { std::process::exit(fun_00101288()); }
fn fun_00101150() {}
fn fun_00101180() {}
fn fini_0() {}
fn dt_init() { fun_00101020(); }
fn dt_fini() {}
fn fun_001012f9(_param_1: i64) {}
fn fun_0010132a(param_1: u32) { println!("{param_1}"); }
fn fun_00101351(param_1: i16) { println!("{param_1}"); }
fn fun_0010137c(param_1: f32) { println!("{param_1}"); }
fn fun_001013b3(param_1: i64) { println!("{param_1}"); }
fn fun_001013dd(param_1: i64) { println!("{param_1}"); }
fn fun_00101407(param_1: usize) { println!("{param_1}"); }
fn fun_00101431(param_1: i8) { println!("{:02x}", param_1 as u8); }
fn fun_0010145b(param_1: u32) { println!("{param_1}"); }
fn fun_00101491(param_1: u32) { println!("{param_1}"); }
fn fun_001014b8(param_1: u8) { println!("{param_1:02x}"); }
fn fun_001014e2(param_1: f64) { println!("{param_1}"); }
fn fun_0010150f(param_1: &[u32; 2]) { println!("{} -- {}", param_1[0], param_1[1]); }
fn fun_00101541(param_1: &[u8], param_2: usize) { for byte in param_1.iter().take(param_2) { print!("{byte:02x}"); } println!(); }
fn fun_001015a3(_param_1: &mut [u8], param_2: usize, _param_3: &[u8]) -> usize { param_2 }
fn fun_00101683(_param_1: &mut [u8], param_2: usize, _param_3: &[u32]) -> usize { param_2 }
fn fun_0010173e() -> u64 { 1 }
fn fun_00101749() -> u64 { 0 }
fn fun_00101754() -> i32 { 0 }

macro_rules! empty_functions { ($($name:ident),* $(,)?) => { $(fn $name() {})* }; }
empty_functions!(fun_00101772, fun_00101779, fun_00101780, fun_00101787,
    fun_0010178e, fun_00101795, fun_0010179c, fun_001017a3, fun_001017aa,
    fun_001017b1, fun_001017b8, fun_001017bf, fun_001017c6, fun_001017cd,
    fun_001017d4, fun_001017db, fun_001017e2, fun_001017e9);

fn main() { let _ = fun_00101288(); }

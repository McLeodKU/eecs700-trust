use std::time::{SystemTime, UNIX_EPOCH};

static mut DAT_00104078: i32 = 1;
static mut DAT_00104080: u8 = 0;

fn _DT_INIT() {}
fn FUN_00101020() {}
fn FUN_00101140() {}
fn FUN_00101170() {}
fn _FINI_0() { unsafe { if DAT_00104080 == 0 { DAT_00104080 = 1; FUN_00101140(); } } }
fn _INIT_0() { FUN_00101170(); }

fn FUN_001011f9() {
    let mut local_10: Option<Vec<u8>> = None;
    unsafe {
        if DAT_00104078 != 0 {
            local_10 = Some(vec![0; 100]);
            if local_10.is_none() { std::process::exit(-1); }
            let _ = local_10.take();
        }
        if DAT_00104078 != 0 {
            let _ = local_10.take();
        }
    }
}

fn FUN_00101257() -> u64 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    FUN_001012a6("Calling bad()...");
    FUN_001011f9();
    FUN_001012a6("Finished bad()");
    0
}
fn FUN_001012a6(param_1: &str) { if !param_1.is_empty() { println!("{param_1}"); } }
fn FUN_001012c8(param_1: &str) { if !param_1.is_empty() { println!("{param_1}"); } }
fn FUN_001012f9(param_1: u32) { println!("{param_1}"); }
fn FUN_00101320(param_1: i16) { println!("{param_1}"); }
fn FUN_0010134b(param_1: f32) { println!("{param_1}"); }
fn FUN_00101382(param_1: i64) { println!("{param_1}"); }
fn FUN_001013ac(param_1: i64) { println!("{param_1}"); }
fn FUN_001013d6(param_1: u64) { println!("{param_1}"); }
fn FUN_00101400(param_1: i8) { println!("{param_1:02x}"); }
fn FUN_0010142a(param_1: u32) { println!("{param_1}"); }
fn FUN_00101460(param_1: u32) { println!("{param_1}"); }
fn FUN_00101487(param_1: u8) { println!("{param_1:02x}"); }
fn FUN_001014b1(param_1: f64) { println!("{param_1}"); }
fn FUN_001014de(param_1: &[u32; 2]) { println!("{} -- {}", param_1[0], param_1[1]); }
fn FUN_00101510(param_1: &[u8]) { for b in param_1 { print!("{b:02x}"); } println!(); }
fn FUN_00101572(_param_1: &mut [u8], _param_2: usize, _param_3: &[u8]) -> usize { 0 }
fn FUN_00101652(_param_1: &mut [u8], _param_2: usize, _param_3: &[u32]) -> usize { 0 }
fn FUN_0010170d() -> u64 { 1 }
fn FUN_00101718() -> u64 { 0 }
fn FUN_00101723() -> i32 { 0 }
fn FUN_00101741() {}
fn FUN_00101748() {}
fn FUN_0010174f() {}
fn FUN_00101756() {}
fn FUN_0010175d() {}
fn FUN_00101764() {}
fn FUN_0010176b() {}
fn FUN_00101772() {}
fn FUN_00101779() {}
fn FUN_00101780() {}
fn FUN_00101787() {}
fn FUN_0010178e() {}
fn FUN_00101795() {}
fn FUN_0010179c() {}
fn FUN_001017a3() {}
fn FUN_001017aa() {}
fn FUN_001017b1() {}
fn FUN_001017b8() {}
fn _DT_FINI() {}

fn main() { let _ = FUN_00101257(); }

#![allow(dead_code, non_snake_case, non_camel_case_types, unused_variables)]

fn _DT_INIT() {}
fn FUN_00101020() { }
fn entry(_param_1: u64, _param_2: u64) { }
fn FUN_00101120() {}
fn FUN_00101150() {}
fn _FINI_0() {}

fn FUN_00101305(param_1: Option<&str>) { if let Some(s) = param_1 { println!("{s}"); } }
fn FUN_00101327(param_1: Option<&str>) { if let Some(s) = param_1 { println!("{s}"); } }
fn FUN_00101358(param_1: u32) { println!("{param_1}"); }
fn FUN_0010137f(param_1: i16) { println!("{param_1}"); }
fn FUN_001013aa(param_1: f32) { println!("{param_1}"); }
fn FUN_001013e1(param_1: i64) { println!("{param_1}"); }
fn FUN_0010140b(param_1: i64) { println!("{param_1}"); }
fn FUN_00101435(param_1: usize) { println!("{param_1}"); }
fn FUN_0010145f(param_1: i8) { println!("{param_1:02x}"); }
fn FUN_00101489(param_1: u32) { println!("{}", char::from_u32(param_1).unwrap_or('�')); }
fn FUN_001014bf(param_1: u32) { println!("{param_1}"); }
fn FUN_001014e6(param_1: u8) { println!("{param_1:02x}"); }
fn FUN_00101510(param_1: f64) { println!("{param_1}"); }
fn FUN_0010153d(param_1: &[u32]) { println!("{} -- {}", param_1[0], param_1[1]); }
fn FUN_0010156f(param_1: &[u8]) { for b in param_1 { print!("{b:02x}"); } println!(); }
fn FUN_001015d1(_param_1: &mut [u8], _param_2: usize, _param_3: &[u8]) -> usize { 0 }
fn FUN_001016b1(_param_1: &mut [u8], _param_2: usize, _param_3: &[u32]) -> usize { 0 }
fn FUN_0010176c() -> u64 { 1 }
fn FUN_00101777() -> u64 { 0 }
fn FUN_00101782() -> i32 { 0 }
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
fn FUN_00101809() {}
fn FUN_00101810() {}
fn FUN_00101817() {}
fn _DT_FINI() {}

fn FUN_001011d9() {
    let local_348 = [0u32; 200];
    let mut au_stack_4e0 = [0u8; 408];
    let _au_stack_810 = [0u8; 816];
    let src = unsafe { std::slice::from_raw_parts(local_348.as_ptr() as *const u8, 800) };
    // The binary requests 800 bytes into a 408-byte destination. Safe Rust cannot perform that overflow;
    // copy only the representable prefix, preserving the initialized observable fields.
    let n = au_stack_4e0.len().min(src.len());
    au_stack_4e0[..n].copy_from_slice(&src[..n]);
    let words = [u32::from_le_bytes([au_stack_4e0[0], au_stack_4e0[1], au_stack_4e0[2], au_stack_4e0[3]]),
                 u32::from_le_bytes([au_stack_4e0[4], au_stack_4e0[5], au_stack_4e0[6], au_stack_4e0[7]])];
    FUN_0010153d(&words);
}

fn FUN_001012b6() -> i32 {
    FUN_00101305(Some("Calling bad()..."));
    FUN_001011d9();
    FUN_00101305(Some("Finished bad()"));
    0
}

fn main() { let _ = FUN_001012b6(); }


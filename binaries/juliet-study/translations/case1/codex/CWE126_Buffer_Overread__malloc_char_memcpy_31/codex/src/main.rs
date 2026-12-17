use std::io::{self, Write};

fn print_line(s: &str) { println!("{s}"); }

fn FUN_00101333(s: &str) { if !s.is_empty() { print_line(s); } }

fn FUN_00101229() {
    let source = vec![b'A'; 0x32];
    let mut local = [b'C'; 99];
    // The native code computes strlen(local) and copies that many bytes from a
    // 50-byte allocation. Safe Rust limits the copy to the available source bytes.
    let copy_len = source.len().min(local.len());
    local[..copy_len].copy_from_slice(&source[..copy_len]);
    let shown = local.iter().position(|&b| b == 0).unwrap_or(local.len());
    print_line(&String::from_utf8_lossy(&local[..shown]));
}

fn FUN_001012e4() -> i32 {
    FUN_00101333("Calling bad()...");
    FUN_00101229();
    FUN_00101333("Finished bad()");
    0
}

fn main() { let _ = io::stdout().flush(); std::process::exit(FUN_001012e4()); }

#[allow(non_snake_case, dead_code)]
fn _DT_INIT() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101020() {}

#[allow(non_snake_case, dead_code)]
fn entry() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101170() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001011a0() {}

#[allow(non_snake_case, dead_code)]
fn _FINI_0() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101355() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101386() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001013ad() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001013d8() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010140f() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101439() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101463() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010148d() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001014b7() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001014ed() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101514() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010153e() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010156b() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010159d() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001015ff() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001016df() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010179a() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017a5() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017b0() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017ce() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017d5() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017dc() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017e3() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017ea() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017f1() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017f8() {}

#[allow(non_snake_case, dead_code)]
fn FUN_001017ff() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101806() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010180d() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101814() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010181b() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101822() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101829() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101830() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101837() {}

#[allow(non_snake_case, dead_code)]
fn FUN_0010183e() {}

#[allow(non_snake_case, dead_code)]
fn FUN_00101845() {}

#[allow(non_snake_case, dead_code)]
fn _DT_FINI() {}


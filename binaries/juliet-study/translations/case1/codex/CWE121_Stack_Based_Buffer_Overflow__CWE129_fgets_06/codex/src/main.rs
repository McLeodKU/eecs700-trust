use std::io::{self, Read};

fn fun_00101303(s: &str) { println!("{s}"); }
fn fun_00101356(x: u32) { println!("{x}"); }
fn fun_001011e9() {
    let mut input = [0u8; 14];
    let mut stdin = io::stdin();
    let n = stdin.read(&mut input).unwrap_or(0);
    if n == 0 { fun_00101303("fgets() failed."); return; }
    let text = String::from_utf8_lossy(&input[..n]);
    let index = text.trim().parse::<i32>().unwrap_or(0);
    let mut local_48 = [0u32; 4];
    let _local_38 = [0u8; 16];
    let _local_28: u64 = 0;
    if index < 0 { fun_00101303("ERROR: Array index is negative."); }
    else {
        // The recovered write is *(local_48 + index * 4). Safe indexing panics for an out-of-range index.
        local_48[index as usize] = 1;
        for i in 0..10 { fun_00101356(local_48[i]); }
    }
}
fn fun_001012b4() { fun_00101303("Calling bad()..."); fun_001011e9(); fun_00101303("Finished bad()"); }
fn main() { fun_001012b4(); }

fn fun_00101325(_x: i64) {}
fn fun_0010137d(_x: i16) {}
fn fun_001013a8(_x: f32) {}
fn fun_001013df(_x: i64) {}
fn fun_00101409(_x: i64) {}
fn fun_00101433(_x: usize) {}
fn fun_0010145d(_x: i8) {}
fn fun_00101487(_x: u32) {}
fn fun_001014bd(_x: u32) {}
fn fun_001014e4(_x: u8) {}
fn fun_0010150e(_x: f64) {}
fn fun_0010153b(_x: &[u32; 2]) {}
fn fun_0010156d(_x: &[u8]) {}
fn fun_001015cf(_dst: &mut [u8], _limit: usize, _src: &[u8]) -> usize { 0 }
fn fun_001016af(_dst: &mut [u8], _limit: usize, _src: &[u32]) -> usize { 0 }
fn fun_0010176a() -> u64 { 1 }
fn fun_00101775() -> u64 { 0 }
fn fun_00101780() -> i32 { 0 }
fn fun_0010179e() {}
fn fun_001017a5() {}
fn fun_001017ac() {}
fn fun_001017b3() {}
fn fun_001017ba() {}
fn fun_001017c1() {}
fn fun_001017c8() {}
fn fun_001017cf() {}
fn fun_001017d6() {}
fn fun_001017dd() {}
fn fun_001017e4() {}
fn fun_001017eb() {}
fn fun_001017f2() {}
fn fun_001017f9() {}
fn fun_00101800() {}
fn fun_00101807() {}
fn fun_0010180e() {}
fn fun_00101815() {}

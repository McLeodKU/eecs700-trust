use std::time::{SystemTime, UNIX_EPOCH};

fn fun_001012e2(s: &str) { if !s.is_empty() { println!("{s}"); } }

fn fun_001011e9() {
    let local_10 = vec![b'A'; 99];
    let mut local_b8 = [0u8; 64];
    // The native strcpy writes 100 bytes into a 64-byte array. Safe Rust rejects
    // the same copy through slice bounds checking instead of using unsafe memory access.
    local_b8[..local_10.len() + 1].copy_from_slice(&[local_10.as_slice(), &[0]].concat());
    let _ = local_b8;
    fun_001012e2("unused");
}

fn fun_00101293() -> u64 {
    let _seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    fun_001012e2("Calling bad()...");
    fun_001011e9();
    fun_001012e2("Finished bad()");
    0
}

fn main() { let _ = fun_00101293(); }

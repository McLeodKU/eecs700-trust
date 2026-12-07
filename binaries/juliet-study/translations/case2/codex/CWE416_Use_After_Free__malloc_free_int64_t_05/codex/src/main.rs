const FLAG: bool = true;

fn print_pointer(value: i64) {
    println!("0x{:x}", value as u64);
}

// 0x001011f9: malloc(0x320), initialize 100 int64_t elements to 5,
// free the allocation, then perform the original post-free read.
fn bad() {
    let mut allocation = vec![0_i64; 100]; // 100 * 8 = 0x320 bytes
    for value in &mut allocation {
        *value = 5;
    }

    // Keep the value observed by the original load before dropping the owner.
    // Safe Rust has no valid way to dereference the freed allocation.
    let observed_after_free = allocation[0];
    drop(allocation);

    if FLAG {
        print_pointer(observed_after_free);
    }
}

// 0x0010128a: program entry selected by __libc_start_main.
fn translated_main() -> i32 {
    println!("Calling bad()...");
    bad();
    println!("Finished bad()");
    0
}

fn main() {
    let _ = translated_main();
}

// Application-defined support routines recovered from the binary. Most are
// startup/teardown or compiler/runtime stubs and are not reached by main.
fn fun_00101000() {}
fn fun_00101020() {}
fn entry() {}
fn fun_00101140() {}
fn fun_00101170() {}
fn fini_0() {}
fn fun_001012d9(_message: &str) {}
fn fun_001012fb(_value: i64) {}
fn fun_0010132c(_value: i32) {}
fn fun_00101353(_value: i32) {}
fn fun_0010137e(_value: f32) {}
fn fun_001013b5(_value: usize) {}
fn fun_001013df(_value: usize) {}
fn fun_00101409(_value: usize) {}
fn fun_00101433(_value: i32) {}
fn fun_0010145d(_value: i32) {}
fn fun_00101493(_value: i32) {}
fn fun_001014ba(_value: i32) {}
fn fun_001014e4(_value: i32) {}
fn fun_00101511(_value: i32) {}
fn fun_00101543(_bytes: &[u8]) {}
fn fun_001015a5(_bytes: &mut [u8]) -> usize { 0 }
fn fun_00101685(_values: &[i32]) -> usize { 0 }
fn fun_00101740() -> i32 { 1 }
fn fun_0010174b() -> i32 { 0 }
fn fun_00101756() -> i32 { 0 }
fn fun_00101774() {}
fn fun_0010177b() {}
fn fun_00101782() {}
fn fun_00101789() {}
fn fun_00101790() {}
fn fun_00101797() {}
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
fn fun_001017f4() {}

fn print_line(s: &str) { println!("{s}"); }

// 0x001011d9: the binary allocates aligned dynamic stack storage and copies
// strlen(source)+1 bytes. Safe Rust bounds checks the destination naturally.
fn fun_001011d9() {
    let source = [b'A'; 11];
    let mut destination = [0u8; 16];
    for (i, byte) in source.iter().copied().enumerate() {
        destination[i] = byte;
    }
    let _ = destination;
}

// 0x0010131e: conditional puts wrapper.
fn fun_0010131e(s: &str) { if !s.is_empty() { print_line(s); } }

// 0x001012cf: application routine reached from the ELF entry path.
fn fun_001012cf() {
    fun_0010131e("Calling bad()...");
    fun_001011d9();
    fun_0010131e("Finished bad()");
}

// Remaining application-defined functions are startup/termination helpers or
// Juliet support helpers not reached by the observed main path.
fn fun_00101000() {}
fn fun_00101020() {}
fn entry() { fun_001012cf(); }
fn fun_00101120() {}
fn fun_00101150() {}
fn fun_00101190() {}
fn _FINI_0() {}
fn fun_00101340(_: &str) {}
fn fun_00101371(_: i32) {}
fn fun_00101398(_: i32) {}
fn fun_001013c3(_: f32) {}
fn fun_001013fa(_: &str) {}
fn fun_00101424(_: &str) {}
fn fun_0010144e(_: &str) {}
fn fun_00101478(_: i32) {}
fn fun_001014a2(_: i32) {}
fn fun_001014d8(_: i32) {}
fn fun_001014ff(_: i32) {}
fn fun_00101529(_: f64) {}
fn fun_00101556(_: &[i32]) {}
fn fun_00101588(_: &[u8], _: usize) {}
fn fun_001015ea(_: &mut [u8], _: usize, _: &[u8]) -> usize { 0 }
fn fun_001016ca(_: &mut [u8], _: usize, _: &[i32]) -> usize { 0 }
fn fun_00101785() -> i32 { 1 }
fn fun_00101790() -> i32 { 0 }
fn fun_0010179b() -> i32 { 0 }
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
fn fun_00101829() {}
fn fun_00101830() {}
fn fun_00101838() {}

fn main() { fun_001012cf(); }

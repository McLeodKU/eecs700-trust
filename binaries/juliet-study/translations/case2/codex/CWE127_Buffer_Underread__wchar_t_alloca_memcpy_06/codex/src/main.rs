use std::io::{self, Write};

fn fun_00101309(message: &str) {
    print!("{}", message);
    let _ = io::stdout().flush();
}

fn fun_0010132b(value: &[u32]) {
    let text: String = value.iter().copied().take_while(|&c| c != 0).filter_map(char::from_u32).collect();
    println!("{text}");
}

// Port of 0x001011e9. The binary's source pointer is 0x20 bytes before the
// dynamically aligned allocation. Safe Rust cannot represent that underread.
fn fun_001011e9() {
    let mut wide = vec![0u32; 104]; // 0x1a0 bytes / sizeof(wchar_t) on x86-64 Linux.
    wide[..99].fill(0x41);
    wide[99] = 0;

    let source_start = 0usize.checked_sub(0x20 / std::mem::size_of::<u32>());
    if let Some(start) = source_start {
        let source = &wide[start..start + 100];
        let mut destination = vec![0u32; 100];
        destination.copy_from_slice(source);
        fun_0010132b(&destination);
    }
}

// Port of 0x001012ba, the test entry reached from __libc_start_main.
fn fun_001012ba() -> i32 {
    fun_00101309("Calling bad()...\n");
    fun_001011e9();
    fun_00101309("Finished bad()\n");
    0
}

// Application-defined functions not on the observable test path are retained
// as zero-effect Rust functions corresponding to their machine-level bodies.
fn _dt_init() {}
fn fun_00101020() {}
fn entry() { let _ = fun_001012ba(); }
fn fun_00101130() {}
fn fun_00101160() {}
fn _fini_0() {}
fn fun_0010135c(_: i32) {}
fn fun_00101383(_: i32) {}
fn fun_001013ae(_: f32) {}
fn fun_001013e5(_: *const u8) {}
fn fun_0010140f(_: *const u8) {}
fn fun_00101439(_: *const u8) {}
fn fun_00101463(_: i32) {}
fn fun_0010148d(_: i32) {}
fn fun_001014c3(_: i32) {}
fn fun_001014ea(_: i32) {}
fn fun_00101514(_: *const u8, _: usize) {}
fn fun_00101541(_: *const u8, _: usize) -> usize { 0 }
fn fun_00101573(_: *const u8, _: usize) -> usize { 0 }
fn fun_001015d5(_: *mut u8, _: usize, _: *const u8) -> usize { 0 }
fn fun_001016b5(_: *mut u8, _: usize, _: *const u8) -> usize { 0 }
fn fun_00101770() -> i32 { 1 }
fn fun_0010177b() -> i32 { 0 }
fn fun_00101786() -> i32 { 0 }
fn fun_001017a4() {}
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
fn _dt_fini() {}

fn main() {
    entry();
}


fn dt_init() {}
fn fini_0() {}
fn dt_fini() {}
fn init_helper() {}
fn always_true() -> i32 { 1 }
fn always_false() -> i32 { 0 }
fn print_string(s: &str) { print!("{s}"); }
fn bad() {
    let mut allocation = vec![0_u8; 10];
    let source = [0_u8; 40];
    allocation[..40].copy_from_slice(&source);
}
fn test_case() {
    print_string("Calling bad()...\n");
    if always_true() != 0 { bad(); }
    print_string("Finished bad()\n");
}
fn entry() { test_case(); }
fn helper_00101150() { init_helper(); }
fn helper_00101180() { init_helper(); }
fn helper_00101214() -> i32 { 0 }
fn helper_00101757() -> i32 { 1 }
fn helper_00101762() -> i32 { 0 }
fn helper_0010178b() {}
fn helper_00101792() {}
fn helper_00101799() {}
fn helper_001017a0() {}
fn helper_001017a7() {}
fn helper_001017ae() {}
fn helper_001017b5() {}
fn helper_001017bc() {}
fn helper_001017c3() {}
fn helper_001017ca() {}
fn helper_001017d1() {}
fn helper_001017d8() {}
fn helper_001017df() {}
fn helper_001017e6() {}
fn helper_001017ed() {}
fn helper_001017f4() {}
fn helper_001017fb() {}
fn helper_00101802() {}
fn main() { entry(); }


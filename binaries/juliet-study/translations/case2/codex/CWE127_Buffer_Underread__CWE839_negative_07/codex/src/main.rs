#![allow(non_snake_case)]

const CONTROL_VALUE: i32 = 5;

fn FUN_0010127f(message: &str) {
    println!("{message}");
}

fn FUN_001012d2(value: i32) {
    println!("{value}");
}

fn FUN_001011c9() {
    let buffer = [0i32; 12];
    let index: i32 = if CONTROL_VALUE == 5 { -5 } else { -1 };

    if CONTROL_VALUE == 5 && index <= 9 {
        // The binary indexes before the beginning of its 12-int stack buffer.
        // Safe Rust rejects the converted out-of-range index instead of reading
        // unrelated stack memory, so the original underread is neutralized.
        if let Some(value) = buffer.get(index as usize) {
            FUN_001012d2(*value);
        }
    }
}

fn FUN_00101230(_argc: i32, _argv: &[String]) -> i32 {
    // The binary calls time(0) and srand(), but their result does not affect
    // the defect path or the observable fixed strings.
    FUN_0010127f("Calling bad()...");
    FUN_001011c9();
    FUN_0010127f("Finished bad()");
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let _ = FUN_00101230(args.len() as i32, &args);
}

// Application-defined runtime/support functions recovered from the binary.
// They are empty initialization/finalization shims or compiler-generated
// placeholders and are retained so every recovered function has a Rust mapping.
fn _DT_INIT() {}
fn FUN_00101020() {}
fn entry() {}
fn FUN_00101110() {}
fn FUN_00101140() {}
fn _FINI_0() {}
fn FUN_001012a1() {}
fn FUN_001012f9() {}
fn FUN_00101324() {}
fn FUN_0010135b() {}
fn FUN_00101385() {}
fn FUN_001013af() {}
fn FUN_001013d9() {}
fn FUN_00101403() {}
fn FUN_00101439() {}
fn FUN_00101460() {}
fn FUN_0010148a() {}
fn FUN_001014b7() {}
fn FUN_001014e9() {}
fn FUN_0010154b() {}
fn FUN_0010162b() {}
fn FUN_001016e6() -> i32 { 1 }
fn FUN_001016f1() -> i32 { 0 }
fn FUN_001016fc() -> i32 { 0 }
fn FUN_0010171a() {}
fn FUN_00101721() {}
fn FUN_00101728() {}
fn FUN_0010172f() {}
fn FUN_00101736() {}
fn FUN_0010173d() {}
fn FUN_00101744() {}
fn FUN_0010174b() {}
fn FUN_00101752() {}
fn FUN_00101759() {}
fn FUN_00101760() {}
fn FUN_00101767() {}
fn FUN_0010176e() {}
fn FUN_00101775() {}
fn FUN_0010177c() {}
fn FUN_00101783() {}
fn FUN_0010178a() {}
fn FUN_00101791() {}
fn _DT_FINI() {}


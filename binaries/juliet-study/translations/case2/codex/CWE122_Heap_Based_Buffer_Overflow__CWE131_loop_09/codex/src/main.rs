use std::io::{self, Write};

const STATIC_CONDITION: i32 = 1;

fn fun_00101020() {}
fn entry() { fun_00101292(); }
fn fun_00101140() {}
fn fun_00101170() {}
fn fini_0() {}
fn dt_init() {}
fn dt_fini() {}

fn fun_00101292() {
    println!("Calling bad()...");
    fun_001011f9();
    println!("Finished bad()");
}

fn fun_001011f9() {
    let mut heap = if STATIC_CONDITION != 0 {
        vec![0u8; 10]
    } else {
        Vec::new()
    };

    if heap.is_empty() {
        std::process::exit(-1);
    }

    // The binary allocates 10 bytes but performs ten 4-byte stores.  Safe
    // slice indexing preserves the allocation size and turns the first
    // invalid store into a bounds-check panic instead of heap corruption.
    let source = [0u8; 40];
    for index in 0usize..=9 {
        let start = index * 4;
        heap[start..start + 4].copy_from_slice(&source[start..start + 4]);
    }

    println!("{}", i32::from_le_bytes(heap[0..4].try_into().unwrap()));
    drop(heap);
}

fn fun_001012e1(value: Option<&str>) { if let Some(v) = value { println!("{v}"); } }
fn fun_00101303(value: Option<&str>) { if let Some(v) = value { print!("{v}"); let _ = io::stdout().flush(); } }
fn fun_00101334(value: i32) { println!("{value}"); }
fn fun_0010135b(value: i16) { println!("{value}"); }
fn fun_00101386(value: f32) { println!("{value}"); }
fn fun_001013bd(value: &str) { println!("{value}"); }
fn fun_001013e7(value: &str) { println!("{value}"); }
fn fun_00101411(value: &str) { println!("{value}"); }
fn fun_0010143b(value: i8) { println!("{value:02x}"); }
fn fun_00101465(value: i32) { let _ = value; }
fn fun_0010149b(value: i32) { println!("{value}"); }
fn fun_001014c2(value: u8) { println!("{value:02x}"); }
fn fun_001014ec(value: f64) { println!("{value}"); }
fn fun_00101519(value: &[i32; 2]) { println!("{} -- {}", value[0], value[1]); }
fn fun_0010154b(value: &[u8], length: usize) { for byte in value.iter().take(length) { print!("{byte}"); } println!(); }
fn fun_001015ad(value: &mut [u8], length: usize, source: &[u8]) -> usize {
    let mut index = 0usize;
    while index < length {
        value[index] = source.get(index).copied().unwrap_or_default();
        index += 1;
    }
    index
}
fn fun_0010168d(value: &mut [u8], length: usize, source: &[i32]) -> usize {
    let mut index = 0usize;
    while index < length {
        value[index] = source.get(index).copied().unwrap_or_default() as u8;
        index += 1;
    }
    index
}

fn fun_00101748() -> i32 { 1 }
fn fun_00101753() -> i32 { 0 }
fn fun_0010175e(value: i32) -> i32 { (value != 0) as i32 }
fn fun_0010177c() {}
fn fun_00101783() {}
fn fun_0010178a() {}
fn fun_00101791() {}
fn fun_00101798() {}
fn fun_0010179f() {}
fn fun_001017a6() {}
fn fun_001017ad() {}
fn fun_001017b4() {}
fn fun_001017bb() {}
fn fun_001017c2() {}
fn fun_001017c9() {}
fn fun_001017d0() {}
fn fun_001017d7() {}
fn fun_001017de() {}
fn fun_001017e5() {}
fn fun_001017ec() {}
fn fun_001017f3() {}

fn main() { entry(); }

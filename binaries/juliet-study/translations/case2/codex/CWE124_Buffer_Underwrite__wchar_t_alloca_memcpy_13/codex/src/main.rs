use std::time::{SystemTime, UNIX_EPOCH};

fn fun_00101310(message: Option<&str>) {
    if let Some(message) = message {
        println!("{message}");
    }
}

fn fun_00101332(chars: &[char]) {
    let text: String = chars.iter().collect();
    println!("{text}");
}

fn fun_001011e9() {
    // Assembly: wmemset(..., 0x41, 0x63), then a possible -0x20-byte source
    // adjustment, followed by memcpy(..., 0x190). Safe Rust cannot perform
    // the invalid underwrite; copy only the valid overlap, if any.
    let source = ['A'; 99];
    let mut destination = ['C'; 99];
    let source_offset = 99usize; // one-past source; global 0x102090 is zero
    let requested = 0x190usize / std::mem::size_of::<u32>();

    if source_offset < source.len() {
        let available = source.len() - source_offset;
        let count = requested.min(available).min(destination.len());
        destination[..count].copy_from_slice(&source[source_offset..source_offset + count]);
    }

    fun_00101332(&destination);
}

fn fun_001012c1() -> i32 {
    let _seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    fun_00101310(Some("Calling bad()..."));
    fun_001011e9();
    fun_00101310(Some("Finished bad()"));
    0
}

fn fun_00101363(value: u32) { println!("{value}"); }
fn fun_0010138a(value: i16) { println!("{value}"); }
fn fun_001013b5(value: f32) { println!("{value:.6}"); }
fn fun_001013ec(value: i64) { println!("{value}"); }
fn fun_00101416(value: i64) { println!("{value}"); }
fn fun_00101440(value: usize) { println!("{value}"); }
fn fun_0010146a(value: i8) { println!("{:02x}", value as u8); }
fn fun_00101494(value: u32) { println!("{value}"); }
fn fun_001014ca(value: u32) { println!("{value}"); }
fn fun_001014f1(value: u8) { println!("{value:02x}"); }
fn fun_0010151b(value: f64) { println!("{value}"); }
fn fun_00101548(values: &[u32; 2]) { println!("{} -- {}", values[0], values[1]); }
fn fun_0010157a(values: &[u8]) {
    for value in values { print!("{value:02x}"); }
    println!();
}
fn fun_001015dc(output: &mut [u8], input: &[u8]) -> usize {
    let mut written = 0;
    while written < output.len() && written * 2 + 1 < input.len() {
        let Some(high) = hex(input[written * 2]) else { break };
        let Some(low) = hex(input[written * 2 + 1]) else { break };
        output[written] = (high << 4) | low;
        written += 1;
    }
    written
}
fn fun_001016bc(output: &mut [u8], input: &[char]) -> usize {
    let bytes: Vec<u8> = input.iter().map(|ch| *ch as u32 as u8).collect();
    fun_001015dc(output, &bytes)
}
fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn fun_00101777() -> u32 { 1 }
fn fun_00101782() -> u32 { 0 }
fn fun_0010178d() -> i32 { 0 }
fn fun_00101020() {}
fn fun_00101130() {}
fn fun_00101160() {}
fn fun_001011a0() {}
fn fun_001011e0() {}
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
fn fun_00101822() {}
fn dt_init() {}
fn dt_fini() {}

fn entry() {
    std::process::exit(fun_001012c1());
}

fn main() {
    entry();
}


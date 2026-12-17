use std::io::{self, Read};

fn fun_001012dc(s: &str) { println!("{s}"); }
fn fun_0010132f(v: i32) { println!("{v}"); }

fn fun_001011d9(input: &str) {
    let index: i32 = input.split_whitespace().next().unwrap_or("-1").parse().unwrap_or(-1);
    let mut buffer = [0_i32; 4]; // Ghidra's local_48 is 16 bytes.
    if index < 0 {
        fun_001012dc("ERROR: Array index is negative.");
    } else {
        buffer[index as usize] = 1;
        for i in 0..10 { fun_0010132f(buffer[i]); }
    }
}

fn fun_0010128d(input: &str) -> i32 {
    fun_001012dc("Calling bad()...");
    fun_001011d9(input);
    fun_001012dc("Finished bad()");
    0
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("stdin read failed");
    let _ = fun_0010128d(&input);
}

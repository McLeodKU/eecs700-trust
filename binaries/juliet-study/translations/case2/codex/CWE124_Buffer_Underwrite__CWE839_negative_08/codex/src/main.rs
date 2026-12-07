fn global_returns_true_or_false() -> i32 {
    1
}

fn bad() {
    let mut buffer = [0i32; 10];
    let mut index: i32 = -1;

    if global_returns_true_or_false() != 0 {
        index = -5;
    }

    if global_returns_true_or_false() != 0 {
        if index <= 9 {
            // The binary writes through a negative array index. Rust's checked
            // indexing turns the equivalent wrapped index into a panic.
            buffer[index as usize] = 1;
        }
    }
}

fn main() {
    println!("Calling bad()...");
    bad();
    println!("Finished bad()");
}

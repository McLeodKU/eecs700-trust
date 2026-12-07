#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Pair { first: i32, second: i32 }

fn print_pair(value: &Pair) { println!("{} -- {}", value.first, value.second); }

fn bad() {
    let source = [Pair::default(); 100];
    let mut destination = [Pair::default(); 100];
    // The binary calls memmove with 0x320 bytes, exactly 100 Pair values.
    destination.copy_from_slice(&source);
    print_pair(&destination[0]);
}

fn main_binary() {
    println!("Calling bad()...");
    bad();
    println!("Finished bad()" );
}

fn main() { main_binary(); }

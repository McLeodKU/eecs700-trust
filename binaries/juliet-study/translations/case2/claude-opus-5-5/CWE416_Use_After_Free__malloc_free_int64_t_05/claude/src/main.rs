//! Rust recompilation of CWE416_Use_After_Free__malloc_free_int64_t_05, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.data` 0x00104078: 32-bit global, initial value 1 (read_memory).
static STATIC_TRUE: i32 = 1;

/// Heap array of 64-bit integers (`None` = NULL pointer).
type Block = Option<Vec<i64>>;

/// `malloc(0x320)` = 800 bytes = 100 x i64; `exit(-1)` on NULL.
fn malloc_i64(count: usize) -> Block {
    let mut v = Vec::new();
    if v.try_reserve_exact(count).is_err() {
        std::process::exit(-1);
    }
    v.resize(count, 0);
    Some(v)
}

/// `free(p)`: ownership moves out of the slot.
fn free(p: &mut Block) {
    drop(p.take());
}

/// FUN_001011f9: the test routine.
fn bad() {
    let mut data: Block = None; // [RBP-0x8] = 0
    if STATIC_TRUE != 0 {
        data = malloc_i64(100);
        if let Some(arr) = data.as_mut() {
            // for (i = 0; i <= 0x63; i++) data[i] = 5   (64-bit stores, stride 8)
            for slot in arr.iter_mut().take(100) {
                *slot = 5;
            }
        }
        free(&mut data);
    }
    if STATIC_TRUE != 0 {
        // The binary loads data[0] from the freed block and prints it with the
        // second "%ld" helper. Here the block is gone; reading it is a panic.
        let first = data.as_ref().expect("use of freed heap block")[0];
        io::print_long_long_line(first);
    }
}

/// FUN_0010128a: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}

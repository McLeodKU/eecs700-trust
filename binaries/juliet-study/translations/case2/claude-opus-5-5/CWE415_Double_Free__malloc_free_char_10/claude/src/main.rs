//! Rust recompilation of CWE415_Double_Free__malloc_free_char_10, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.data` 0x00104078: 32-bit global, initial value 1 (read_memory).
static GLOBAL_TRUE: i32 = 1;

/// Heap block of 100 bytes (`malloc(0x64)`); `None` plays the role of NULL.
type Block = Option<Vec<u8>>;

/// `malloc(n)`; on failure the binary calls `exit(-1)`.
fn malloc(n: usize) -> Block {
    let mut v = Vec::new();
    if v.try_reserve_exact(n).is_err() {
        std::process::exit(-1);
    }
    v.resize(n, 0);
    Some(v)
}

/// `free(p)`: takes ownership out of the slot and releases it.
/// `free(NULL)` is a no-op.
fn free(p: &mut Block) {
    drop(p.take());
}

/// FUN_001011f9: the test routine.
fn bad() {
    let mut data: Block = None; // [RBP-0x8] = 0
    if GLOBAL_TRUE != 0 {
        data = malloc(100);
        free(&mut data); // first CALL free
    }
    if GLOBAL_TRUE != 0 {
        // Second CALL free on the same pointer. In the binary this is a double
        // free; here ownership already left `data`, so the slot is empty.
        free(&mut data);
    }
}

/// FUN_00101257: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}

//! Rust recompilation of CWE415_Double_Free__malloc_free_char_34, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// Heap block (`None` = NULL pointer).
type Block = Option<Vec<u8>>;

/// `malloc(n)`; the binary calls `exit(-1)` when it returns NULL.
fn malloc(n: usize) -> Block {
    let mut v = Vec::new();
    if v.try_reserve_exact(n).is_err() {
        std::process::exit(-1);
    }
    v.resize(n, 0);
    Some(v)
}

/// `free(p)`: ownership moves out of the slot; `free(NULL)` does nothing.
fn free(p: &mut Block) {
    drop(p.take());
}

/// The 8-byte stack slot at [RBP-0x18] is written through one member and read
/// back through another at [RBP-0x10] (pointer handed over unchanged). In Rust
/// this is a move of the owning value between two names.
struct Handoff {
    unioned: Block,
}

/// FUN_001011f9: the test routine.
fn bad() {
    let mut data: Block = malloc(100); // [RBP-0x8] = malloc(0x64)
    free(&mut data); // first free
    let handoff = Handoff { unioned: data }; // [RBP-0x18] = data
    let mut data2: Block = handoff.unioned; // [RBP-0x10] = [RBP-0x18]
    // Second free of the same pointer in the binary. Ownership already left
    // `data` at the first free, so `data2` holds nothing and nothing is freed.
    free(&mut data2);
}

/// FUN_00101253: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}

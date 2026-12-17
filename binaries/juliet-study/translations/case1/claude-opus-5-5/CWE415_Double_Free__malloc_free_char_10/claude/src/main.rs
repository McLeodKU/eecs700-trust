//! Rust port of CWE415_Double_Free__malloc_free_char_10 (from Ghidra output).
mod io;

/// Global int at 0x00104078 (.data, value 1, never written): `globalTrue`.
static GLOBAL_TRUE: i32 = 1;

/// C `free(ptr)` on an owning pointer slot. Ownership is moved out of the slot and the
/// allocation is dropped; a slot that no longer owns anything (already freed, or NULL)
/// has nothing to drop, like `free(NULL)`.
fn free(slot: &mut Option<Vec<u8>>) {
    if let Some(block) = slot.take() {
        drop(block);
    }
}

/// FUN_001011f9: allocates 100 bytes, frees them, then frees the same pointer again.
fn bad() {
    let mut data: Option<Vec<u8>> = None; // char *data = NULL
    if GLOBAL_TRUE != 0 {
        // malloc(100); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
        data = Some(vec![0u8; 100]);
        free(&mut data); // first free
    }
    if GLOBAL_TRUE != 0 {
        // Second free of the same pointer. In Rust the first free moved ownership out, so
        // there is no second owner to release: this call finds the slot empty.
        // (A literal `drop(data); ... drop(data);` is rejected at compile time with
        // E0382 "use of moved value" -- see validation/compilation.txt.)
        free(&mut data);
    }
}

/// FUN_00101257 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

//! Rust port of CWE415_Double_Free__malloc_free_char_34 (from Ghidra output + disassembly).
mod io;

/// The 8-byte stack slot at rbp-0x18 through which the pointer is passed (written as one
/// field and read back as one field; the disassembly shows a single 8-byte slot).
struct PointerCarrier {
    data: Option<Vec<u8>>,
}

/// C `free(ptr)` on an owning pointer slot (see translation_notes.md).
fn free(slot: &mut Option<Vec<u8>>) {
    if let Some(block) = slot.take() {
        drop(block);
    }
}

/// FUN_001011f9: malloc(100), free, pass the pointer through a stack slot, free again.
fn bad() {
    let mut data: Option<Vec<u8>>; // [rbp-0x8] = NULL
    // malloc(100); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
    data = Some(vec![0u8; 100]);
    free(&mut data); // first free
    // [rbp-0x18] = data; [rbp-0x10] = [rbp-0x18]. Ownership was already released above,
    // so what travels through the carrier is the empty (moved-from) slot.
    let carrier = PointerCarrier { data };
    let mut data2 = carrier.data;
    // Second free of the same pointer: nothing left to release in Rust.
    free(&mut data2);
}

/// FUN_00101253 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

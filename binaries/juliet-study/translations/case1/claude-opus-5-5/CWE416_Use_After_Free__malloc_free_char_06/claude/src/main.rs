//! Rust port of CWE416_Use_After_Free__malloc_free_char_06 (from Ghidra output).
mod io;

/// C `free(ptr)` on an owning pointer slot: the allocation is moved out and dropped.
fn free(slot: &mut Option<Vec<u8>>) {
    if let Some(block) = slot.take() {
        drop(block);
    }
}

/// FUN_00101209: fills a 100-byte heap string, frees it, then prints it.
fn bad() {
    // malloc(100); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
    let mut data: Option<Vec<u8>> = Some(vec![0u8; 100]);
    if let Some(d) = data.as_mut() {
        d[..99].fill(b'A'); // memset(data, 'A', 99)
        d[99] = 0;
    }
    free(&mut data);
    // printLine(data) after free. Safe Rust cannot keep a usable reference past the free
    // (a literal transliteration fails with E0382, see validation/compilation.txt); what
    // remains is the empty, moved-from slot, which printLine treats like NULL.
    io::print_line(data.as_deref());
}

/// FUN_00101288 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

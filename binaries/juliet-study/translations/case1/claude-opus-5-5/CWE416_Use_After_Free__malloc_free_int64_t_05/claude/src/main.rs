//! Rust port of CWE416_Use_After_Free__malloc_free_int64_t_05 (from Ghidra output).
mod io;

/// File-scope int at 0x00104078 (.data, value 1, never written): `staticTrue`.
static STATIC_TRUE: i32 = 1;

/// C `free(ptr)` on an owning pointer slot: the allocation is moved out and dropped.
fn free(slot: &mut Option<Vec<i64>>) {
    if let Some(block) = slot.take() {
        drop(block);
    }
}

/// FUN_001011f9: fills 100 int64 values on the heap, frees them, then prints data[0].
fn bad() {
    let mut data: Option<Vec<i64>> = None; // int64_t *data = NULL
    if STATIC_TRUE != 0 {
        // malloc(800) = 100 x int64_t; exit(-1) on NULL in the binary.
        let mut block = vec![0i64; 100];
        for v in block.iter_mut() {
            *v = 5;
        }
        data = Some(block);
        free(&mut data);
    }
    if STATIC_TRUE != 0 {
        // printLongLongLine(data[0]) after free. The original dereferences the dangling
        // pointer; in safe Rust only the empty (moved-from) slot is left, and dereferencing
        // it panics instead of reading freed memory. (A literal transliteration fails to
        // compile with E0382, see validation/compilation.txt.)
        let d = data.as_ref().expect("data used after free");
        io::print_long_long_line(d[0]);
    }
}

/// FUN_0010128a (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

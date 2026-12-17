//! Rust recompilation of CWE416_Use_After_Free__malloc_free_char_06, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102004 holds the 32-bit constant 5; the code compares an
/// immediate 5 with 5 (`MOV EAX,0x5; CMP EAX,0x5`), so both guards are true.
const STATIC_CONST_FIVE: i32 = 5;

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

/// FUN_00101209: the test routine.
fn bad() {
    let mut data: Block = None; // [RBP-0x8] = 0
    if STATIC_CONST_FIVE == 5 {
        data = malloc(100); // malloc(0x64)
        if let Some(buf) = data.as_mut() {
            buf[..99].fill(b'A'); // memset(data, 0x41, 0x63)
            buf[99] = 0; // data[0x63] = 0
        }
        free(&mut data);
    }
    if STATIC_CONST_FIVE == 5 {
        // The binary passes the freed pointer to the puts wrapper (use after
        // free). Ownership left `data` at free(), so the wrapper sees NULL and
        // prints nothing.
        io::print_line(data.as_deref());
    }
}

/// FUN_00101288: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102008
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102019
}

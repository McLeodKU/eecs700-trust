//! Rust recompilation of CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x0010208c: 32-bit constant 1 (read_memory), tested with TEST/JZ.
static GLOBAL_CONST_TRUE: i32 = 1;

/// `snprintf(dest, size, "%s", src)`: writes min(strlen(src), size-1) chars and
/// a NUL. The destination range is bounds-checked, so a `size` larger than the
/// real buffer panics instead of writing past it.
fn snprintf_s(dest: &mut [u8], size: usize, src: &[u8]) {
    if size == 0 {
        return;
    }
    let n = io::strlen(src).min(size - 1);
    dest[..n].copy_from_slice(&src[..n]);
    dest[n] = 0;
}

/// FUN_00101219: the test routine.
fn bad() {
    let mut data: Option<Vec<u8>> = None; // [RBP-0x8] = 0
    if GLOBAL_CONST_TRUE != 0 {
        // malloc(0x32) = 50 bytes; exit(-1) on NULL.
        let mut v = Vec::new();
        if v.try_reserve_exact(50).is_err() {
            std::process::exit(-1);
        }
        v.resize(50, 0);
        v[0] = 0;
        data = Some(v);
    }
    // [RBP-0x70]: 100-byte source; memset(source, 'C', 0x63); source[99] = 0.
    let mut source = [0u8; 100];
    source[..99].fill(b'C');
    source[99] = 0;

    // snprintf(data, 0x64, "%s", source): 100 bytes into the 50-byte block.
    // (A NULL `data` would also be a crash in the binary; here it is a panic.)
    let dest = data.as_mut().expect("NULL destination");
    snprintf_s(dest, 100, &source);
    io::print_line(data.as_deref());
    drop(data.take()); // free(data)
}

/// FUN_001012b2: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102007
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102018
}

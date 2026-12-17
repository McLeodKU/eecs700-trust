//! Rust recompilation of CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102004 holds 5; the code compares immediate 5 with 5.
const STATIC_CONST_FIVE: i32 = 5;

/// A `wchar_t *` into a buffer: the buffer plus an element offset that may be
/// negative (pointer arithmetic below the start).
struct WidePtr<'a> {
    buf: &'a [i32],
    offset: isize,
}

impl WidePtr<'_> {
    /// Reads `n` elements starting at the pointer (the memcpy source range).
    fn read(&self, n: usize) -> &[i32] {
        let start = self.offset as usize; // a negative offset wraps to a huge index
        &self.buf[start..start.wrapping_add(n)]
    }
}

/// FUN_001011e9: the test routine.
fn bad() {
    // alloca: size constant 0x198 in the rounding sequence = 400 + 8, i.e.
    // alloca(400) = 100 wchar_t.
    let mut data_buffer = vec![0i32; 100];
    data_buffer[..99].fill('A' as i32); // wmemset(dataBuffer, L'A', 99)
    data_buffer[99] = 0; // dataBuffer[99] = 0 (offset 0x18c)

    let mut data: Option<WidePtr> = None; // [RBP-0x8], uninitialised if guard false
    if STATIC_CONST_FIVE == 5 {
        // data = dataBuffer - 8 (SUB RAX,0x20 = 8 wchar_t before the buffer)
        data = Some(WidePtr { buf: &data_buffer, offset: -8 });
    }

    let mut dest = [0i32; 100]; // [RBP-0x1a0], 0x190 = 400 bytes
    dest[..99].fill('C' as i32); // wmemset(dest, L'C', 99)
    dest[99] = 0; // [RBP-0x14]

    // memcpy(dest, data, 400): reads 32 bytes before dataBuffer in the binary.
    // The safe slice of the source range panics on the negative start.
    let src = data.as_ref().expect("uninitialised source pointer").read(100);
    dest.copy_from_slice(src);
    dest[99] = 0;
    io::print_wline(Some(&dest));
}

/// FUN_001012ba: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102008
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102019
}

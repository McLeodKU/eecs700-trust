//! Rust recompilation of CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102090: 32-bit constant 5, loaded from memory and compared with 5.
static GLOBAL_CONST_FIVE: i32 = 5;

/// A `wchar_t *` into a buffer: buffer plus a possibly negative element offset.
struct WidePtrMut<'a> {
    buf: &'a mut [i32],
    offset: isize,
}

impl WidePtrMut<'_> {
    /// The `n`-element range starting at the pointer (memcpy destination).
    fn range_mut(&mut self, n: usize) -> &mut [i32] {
        let start = self.offset as usize; // negative offset wraps to a huge index
        &mut self.buf[start..start.wrapping_add(n)]
    }
}

/// FUN_001011e9: the test routine.
fn bad() {
    // alloca with rounding constant 0x198 = 400 + 8 => alloca(400) = 100 wchar_t.
    let mut data_buffer = vec![0i32; 100];
    data_buffer[..99].fill('A' as i32); // wmemset(dataBuffer, L'A', 99)
    data_buffer[99] = 0; // offset 0x18c

    let mut data: Option<WidePtrMut> = None; // [RBP-0x8], uninitialised if guard false
    if GLOBAL_CONST_FIVE == 5 {
        // data = dataBuffer - 8 (SUB RAX,0x20)
        data = Some(WidePtrMut { buf: &mut data_buffer, offset: -8 });
    }
    // [RBP-0x1a0]: source wchar_t[100]
    let mut source = [0i32; 100];
    source[..99].fill('C' as i32); // wmemset(source, L'C', 99)
    source[99] = 0; // [RBP-0x14]

    let data = data.as_mut().expect("uninitialised destination pointer");
    // memcpy(data, source, 400): writes 32 bytes before dataBuffer in the binary.
    // The safe destination slice panics on the negative start.
    data.range_mut(100).copy_from_slice(&source);
    data.range_mut(100)[99] = 0; // data[99] = 0 (offset 0x18c)
    io::print_wline(Some(data.range_mut(100)));
}

/// FUN_001012c1: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}

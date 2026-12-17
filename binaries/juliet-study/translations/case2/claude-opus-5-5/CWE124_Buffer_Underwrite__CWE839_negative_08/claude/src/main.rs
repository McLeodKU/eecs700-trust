//! Rust recompilation of CWE124_Buffer_Underwrite__CWE839_negative_08, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// FUN_001011c9: file-local predicate, returns 1.
fn static_returns_true() -> i32 {
    1
}

/// FUN_001011d4: file-local predicate, returns 0 (no callers in the binary).
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

/// FUN_001011df: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x4] = 0xffffffff
    if static_returns_true() != 0 {
        data = -5; // 0xfffffffb
    }
    if static_returns_true() != 0 {
        // [RBP-0x30..-0x8]: ten zeroed 32-bit ints.
        let mut buffer = [0i32; 10];
        // Upper bound only (`CMP data,0x9; JG`).
        if data <= 9 {
            // CDQE + [RBP + idx*4 - 0x30]: data = -5 writes 20 bytes below the
            // array in the binary. As usize the index is huge and the safe
            // index operation panics.
            buffer[data as usize] = 1;
            for v in &buffer {
                io::print_int_line(*v);
            }
        } else {
            // .rodata 0x102008 (the binary uses this text on the > 9 branch)
            io::print_line(Some(b"ERROR: Array index is negative."));
        }
    }
}

/// FUN_0010126c: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102028
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102039
}

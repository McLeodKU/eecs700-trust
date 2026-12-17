//! Rust port of CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08 (from Ghidra output).
mod io;

/// FUN_00101209: file-local predicate, always 1.
fn static_returns_true() -> i32 {
    1
}

/// FUN_00101214: file-local predicate, always 0 (no callers in the binary).
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

/// Byte image of an `int` array (what memmove copies).
fn int_array_bytes<const N: usize>(a: &[i32; N]) -> Vec<u8> {
    a.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

/// FUN_0010121f: allocates 10 bytes and memmoves a 40-byte int[10] into it.
fn bad() {
    let mut data: Option<Vec<u8>> = None; // int *data = NULL
    if static_returns_true() != 0 {
        // malloc(10) (byte count, not 10 * sizeof(int)); exit(-1) on NULL in the binary.
        data = Some(vec![0u8; 10]);
    }
    let source = [0i32; 10]; // local_38/local_28/local_18: 40 zeroed bytes
    let src = int_array_bytes(&source);
    // memmove(data, source, 0x28). If data were NULL the binary would fault; the port panics
    // on the unwrap (unreachable: the predicate is constant 1).
    let dst = data.as_mut().expect("data is NULL");
    // Destination range 0..40 on a 10-byte Vec: the slice range check panics here.
    dst[..0x28].copy_from_slice(&src[..0x28]);
    io::print_int_line(i32::from_ne_bytes(dst[0..4].try_into().unwrap()));
    drop(data); // free(data)
}

/// FUN_001012a1 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}

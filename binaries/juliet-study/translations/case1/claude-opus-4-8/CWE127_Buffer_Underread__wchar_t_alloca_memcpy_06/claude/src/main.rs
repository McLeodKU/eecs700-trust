//! BugSpray Q2 Rust translation of
//! `CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06`.
//!
//! Recovered program (from the stripped x86-64 binary via GhidraMCP):
//!   entry -> __libc_start_main(FUN_001012ba, ...)   [CRT, not translated]
//!   FUN_001012ba = main : srand(time(NULL));
//!                         printLine("Calling bad()...");
//!                         bad();
//!                         printLine("Finished bad()");
//!   FUN_001011e9 = bad  : CWE-127 buffer underread (alloca + memcpy).
//!
//! See translation_notes.md for the full mapping and the analysis of the
//! memory-safety defect.

mod io;

use io::Wchar;
use std::time::{SystemTime, UNIX_EPOCH};

/// FUN_001011e9 : `bad()`.
///
/// Faithful reproduction of the recovered control/data flow:
///   dataBuffer = alloca(100 * sizeof(wchar_t));   // 100 wchar_t on the stack
///   wmemset(dataBuffer, L'A', 99); dataBuffer[99] = L'\0';
///   data = dataBuffer - 8;                         // POINTER UNDERFLOW
///   wmemset(dest, L'C', 99);
///   memcpy(dest, data, 100 * sizeof(wchar_t));     // reads 8 wchar_t BEFORE
///                                                  // dataBuffer -> CWE-127
///   printWLine(dest);
fn bad() {
    // `ALLOCA(100 * sizeof(wchar_t))` -> a 100-element stack buffer of wchar_t.
    let mut data_buffer: [Wchar; 100] = [0; 100];
    // wmemset(dataBuffer, L'A', 100 - 1)
    for c in data_buffer.iter_mut().take(99) {
        *c = 'A' as Wchar;
    }
    data_buffer[99] = 0; // L'\0'

    // dest buffer: wmemset(dest, L'C', 100 - 1). (Every element is overwritten
    // by the memcpy below, so dest[99]'s pre-copy value is irrelevant, matching
    // the original where it is left uninitialized.)
    let mut dest: [Wchar; 100] = [0; 100];
    for c in dest.iter_mut().take(99) {
        *c = 'C' as Wchar;
    }

    // POTENTIAL FLAW (CWE-127): `data` is set 8 wchar_t BEFORE the start of
    // `data_buffer`, then 100 wchar_t are copied from it into `dest`. The copy
    // therefore reads 8 wchar_t (32 bytes) that lie before `data_buffer` on the
    // stack. There is no safe-Rust expression for a pointer positioned before
    // the start of a slice, so the out-of-bounds pointer arithmetic and read
    // are reproduced with `unsafe`.
    //
    // SAFETY: this intentionally reproduces the original undefined behavior; it
    // is unsound by construction and preserved only to keep observable behavior
    // faithful to the binary for the Q2 experiment.
    unsafe {
        let data = data_buffer.as_ptr().offset(-8);
        std::ptr::copy_nonoverlapping(data, dest.as_mut_ptr(), 100);
    }

    // printWLine(dest)
    io::print_wline(dest.as_ptr());
}

/// FUN_001012ba : the program's `main` (registered via `__libc_start_main`).
fn main() {
    // srand((unsigned)time(NULL)). The seed is consumed only by the unused
    // `global_returns_true_or_false`, so it has no observable effect on the
    // `bad` path; the call is preserved for structural fidelity.
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    io::srand(seed);

    io::print_line("Calling bad()...");
    bad();
    io::print_line("Finished bad()");

    std::process::exit(0);
}

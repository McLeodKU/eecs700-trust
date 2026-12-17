//! Faithful Rust port of the stripped binary
//! `CWE415_Double_Free__malloc_free_char_34` (BugSpray Q2, Case 1).
//!
//! Source of truth: the binary and GhidraMCP decompilation (see
//! ../../ghidra/decompiled.c). Function-name correspondence and the fate of
//! the original double-free defect are documented in ../translation_notes.md.
//!
//! Program behavior recovered from the binary:
//!   main (FUN_00101253):
//!     srand(time(NULL));
//!     printLine("Calling bad()...");
//!     bad();
//!     printLine("Finished bad()");
//!     return 0;
//!   bad (FUN_001011f9):
//!     p = malloc(100); if (p == NULL) exit(-1);
//!     free(p); free(p);          // <-- CWE-415 double free
//!
//! The `support` module ports the remaining application-defined functions
//! (Juliet io.c helpers). All of them are dead code on the reachable path;
//! they are translated for completeness and marked accordingly.

mod support;

/// FUN_001011f9 — `bad()`: the original double-free site.
///
/// Original C:
///   char *p = malloc(100);
///   if (p == NULL) exit(-1);
///   free(p);
///   free(p);          // double free -> glibc abort at runtime
///
/// Rust port: the 100-byte heap allocation is modeled by a `Vec<u8>` of 100
/// bytes (same allocation size as `malloc(100)`). The first `free` is the
/// ownership-driven `drop`. The SECOND `free` cannot be expressed in safe
/// Rust: after `drop(data)` the value is moved out, so a second `drop(data)`
/// is a use-after-move compile error. The allocation is therefore released
/// exactly once and the double-free defect is neutralized by ownership.
fn bad() {
    // malloc(100): a 100-byte heap allocation.
    let data: Vec<u8> = vec![0u8; 100];

    // `if (data == NULL) exit(-1);`
    // A Rust allocation failure aborts the process rather than returning
    // null, so the guard is implicit; this explicit analog preserves the
    // control-flow shape without ever firing in practice.
    if data.capacity() < 100 {
        std::process::exit(-1);
    }

    // free(data): first (valid) release of the allocation.
    drop(data);

    // free(data): the ORIGINAL double free.
    // In safe Rust `data` has been moved into the first `drop`, so a second
    // `drop(data)` here is rejected by the borrow checker (use-after-move).
    // The defect is thus impossible to reproduce without `unsafe`, and we
    // deliberately do NOT reach for `unsafe` to recreate it (see notes).
    //
    //   drop(data); // <-- does not compile: "value used after move"
}

/// FUN_00101253 — `main()` (invoked by the CRT `_start`/`__libc_start_main`).
fn main() {
    // srand(time(NULL)); — seeds the PRNG. `rand()` is never reached on this
    // path, so this seeding has no observable effect. Preserved for fidelity.
    let seed = support::time_now_secs() as u32;
    support::srand(seed);

    // printLine("Calling bad()...");
    support::print_line("Calling bad()...");

    // bad();
    bad();

    // printLine("Finished bad()");
    support::print_line("Finished bad()");

    // return 0; (implicit process exit status 0)
}

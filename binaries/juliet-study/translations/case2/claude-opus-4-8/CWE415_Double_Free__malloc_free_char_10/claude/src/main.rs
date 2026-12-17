//! BugSpray Q2 Case 2 — direct Rust recompilation of the stripped binary
//! `CWE415_Double_Free__malloc_free_char_10`.
//!
//! Produced from Ghidra machine-level views (disassembly, symbols, strings,
//! data, cross-references) ONLY. No decompiler output was used.
//!
//! Recovered program (bad-only build):
//!   _start -> __libc_start_main(main)
//!   main @ 0x101257:
//!       srand(time(NULL));               // seed, never consumed
//!       puts("Calling bad()...");        // via printLine @ 0x1012a6
//!       bad();                           // @ 0x1011f9
//!       puts("Finished bad()");
//!       return 0;
//!   bad @ 0x1011f9:
//!       data = NULL;
//!       if (globalTrue) {                // globalTrue == 1  @ 0x104078
//!           data = malloc(100);          // EDI=0x64, call malloc@plt
//!           if (data == NULL) exit(-1);  // EDI=0xffffffff, call exit@plt
//!           free(data);                  // call free@plt
//!       }
//!       if (globalTrue) {
//!           free(data);                  // DOUBLE FREE (same pointer)
//!       }
//!
//! The defect is a double free of the same 100-byte heap allocation: both
//! `if (globalTrue)` guards are taken (globalTrue is the constant 1), so the
//! chunk is freed twice.

/// `globalTrue` as read from .data at 0x104078 (the 4-byte int value 1).
/// (The adjacent int at 0x10407c is `globalFive` == 5, unused here.)
const GLOBAL_TRUE: i32 = 1;

/// Size passed to malloc in `bad` (EDI = 0x64 = 100 bytes of char).
const MALLOC_LEN: usize = 100;

/// printLine @ 0x1012a6: `if (line != NULL) puts(line);`
/// In the binary the format path is the libc `puts`, i.e. the string followed
/// by a newline on stdout. `println!` reproduces that exactly.
fn print_line(line: &str) {
    println!("{line}");
}

/// Faithful stand-in for the `srand(time(NULL))` call in `main`.
///
/// The recovered program seeds the C PRNG but never calls `rand`, so this has
/// no observable effect. It is kept to mirror the binary's call graph without
/// inventing behavior; the seed is computed and discarded.
fn seed_rng_from_time() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let _seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // No PRNG state is consumed anywhere in the program (rand is never called),
    // so the seed is intentionally dropped. Equivalent to srand(time(NULL)).
}

/// bad @ 0x1011f9 — the double-free routine.
///
/// The original frees the same `malloc`-returned pointer twice. In safe Rust
/// ownership is tracked by the type system: once the allocation is moved out of
/// `data` and dropped (the first "free"), `data` holds `None`, so the second
/// "free" drops `None` and is a no-op. Safe Rust therefore *neutralizes* the
/// double free — there is no second deallocation of the live chunk, and no
/// abort. No `unsafe` is required to express the control/data flow.
fn bad() {
    // C: void *data = NULL;  (modeled as an owning Option over a heap buffer)
    let mut data: Option<Box<[u8]>> = None;

    // C: if (globalTrue) { data = malloc(100); if (!data) exit(-1); free(data); }
    if GLOBAL_TRUE != 0 {
        // malloc(100): 100 uninitialized chars. Contents are never read, so a
        // zero-initialized heap buffer is behaviorally equivalent and safe.
        // Rust aborts via the allocation-error handler on OOM, which stands in
        // for the `if (data == NULL) exit(-1)` guard (unreachable for 100 bytes).
        data = Some(vec![0u8; MALLOC_LEN].into_boxed_slice());

        // free(data): hand ownership to drop.
        drop(data.take());
    }

    // C: if (globalTrue) { free(data); }   // the double free
    if GLOBAL_TRUE != 0 {
        // `data` is already None (moved out above). Dropping None deallocates
        // nothing: the double free cannot occur. This is the neutralization.
        drop(data.take());
    }
}

/// main @ 0x101257.
fn main() {
    seed_rng_from_time(); // srand(time(NULL))
    print_line("Calling bad()..."); // string @ 0x102004
    bad(); // @ 0x1011f9
    print_line("Finished bad()"); // string @ 0x102015
    // main returns 0 -> process exit status 0.
}

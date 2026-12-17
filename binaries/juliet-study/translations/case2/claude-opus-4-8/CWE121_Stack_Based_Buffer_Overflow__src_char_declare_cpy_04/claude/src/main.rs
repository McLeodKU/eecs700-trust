//! Rust recompilation of the stripped x86-64 binary
//! `CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04`.
//!
//! Produced directly from Ghidra machine-level views (disassembly, strings,
//! call targets / PLT xrefs, data). No decompiler output was used at any point.
//!
//! Reachable program (entry `main` -> `bad` -> `print_line`):
//!   * FUN_00101293  main        -> `main`
//!   * FUN_001011e9  bad         -> `bad`
//!   * FUN_001012e2  printLine   -> `print_line`
//!
//! The binary contains 40 further functions: C-runtime stubs (`_start`,
//! register/deregister_tm_clones, the __cxa_finalize PLT thunk) and unreachable
//! Juliet `std_testcase` harness helpers (printIntLine/printFloatLine/
//! printStructLine/decodeHexChars/decodeHexWChars/globalReturnsTrue/False/
//! globalReturnsTrueOrFalse and empty stubs). None are called from `main` in
//! this bad-only build; they produce no observable behavior and are documented
//! in translation_notes.md / function_inventory.csv rather than translated.

use std::io::{self, Write};

/// printLine @ FUN_001012e2.
/// Original: `if (line != NULL) puts(line);`  (`puts` writes the NUL-terminated
/// string followed by a newline). `line` is a NUL-terminated byte buffer here,
/// mirroring the `char *` argument.
fn print_line(line: &[u8]) {
    // The original NULL guard is always true at the call sites used below
    // (a Rust slice is never null).
    let end = line.iter().position(|&b| b == 0).unwrap_or(line.len());
    let stdout = io::stdout();
    let mut h = stdout.lock();
    let _ = h.write_all(&line[..end]);
    let _ = h.write_all(b"\n");
}

/// bad @ FUN_001011e9.
///
/// Stack frame recovered from the disassembly (`SUB RSP,0xb0`):
///   * `data`         pointer    at RBP-0x08, set to &source (LEA RAX,[RBP-0x70])
///   * `source[100]`  buffer     at RBP-0x70  (memset 'A'(0x41) x 0x63=99, then
///                                             byte at +0x63 set to 0)
///   * `dest[50]`     buffer     at RBP-0xb0  (zeroed: 6 qwords + 1 word = 50 B)
///
/// `if (STATIC_CONST_TRUE)` is emitted as `MOV EAX,1; TEST EAX,EAX; JZ ...`, so
/// the guarded block always executes. The sink is `strcpy(dest, source)`
/// (CALL 0x101030 == strcpy@plt) which copies 100 bytes (99 'A' + NUL) into the
/// 50-byte `dest` — the stack-based buffer overflow (CWE-121). Afterwards
/// `printLine(data)` prints `source` (the pointer `data` targets RBP-0x70).
fn bad() {
    // char source[100];  (RBP-0x70)
    let mut source = [0u8; 100];

    // STATIC_CONST_TRUE branch (always taken).
    // memset(source, 'A', 99); source[99] = '\0';
    for b in source.iter_mut().take(99) {
        *b = b'A';
    }
    source[99] = 0;

    // char dest[50]; zero-initialized  (RBP-0xb0)
    let mut dest = [0u8; 50];

    // strcpy(dest, source): copy bytes through the NUL terminator.
    // In the binary this is libc `strcpy`, an unchecked copy that overflows the
    // 50-byte `dest`. In safe Rust the indexed store `dest[i]` is bounds-checked:
    // when `i` reaches 50 while `source` still holds non-NUL 'A' bytes, the
    // program PANICS ("index out of bounds") instead of corrupting the stack.
    // The overflow is thereby neutralized (see translation_notes.md).
    let mut i = 0usize;
    loop {
        let c = source[i];
        dest[i] = c; // bounds-checked store; panics at i == 50
        if c == 0 {
            break;
        }
        i += 1;
    }

    // Keep `dest` observably live (it is written but, as in the original, never
    // read back) without affecting behavior.
    let _ = dest;

    // printLine(data); data == &source. Not reached: the copy above panics
    // first. Retained to preserve the original control flow faithfully.
    print_line(&source);
}

/// main @ FUN_00101293.
fn main() {
    // srand(time(NULL)); — seeds the libc PRNG. `rand()` is used only by the
    // unreachable helper globalReturnsTrueOrFalse, so the seed has no observable
    // effect here. Represented as a time read whose result is discarded.
    let _ = seed_from_time();

    // printLine("Calling bad()...");
    print_line(b"Calling bad()...\0");
    // bad();
    bad();
    // printLine("Finished bad()");
    print_line(b"Finished bad()\0");
    // implicit `return 0;`
}

/// Mirror of `srand(time(NULL))` without external crates: compute a time-based
/// seed and discard it (no reachable code consumes the PRNG).
fn seed_from_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

//! BugSpray Q2 Case 2 — direct Rust recompilation of the stripped binary
//! CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17
//!
//! Recovered from Ghidra MCP machine-level views only (disassembly, symbols,
//! data, string/memory reads). No decompiler output was used.
//!
//! Program structure (OMITGOOD build): the entry point runs main(), which seeds
//! the C RNG, prints "Calling bad()...", runs bad(), then prints "Finished
//! bad()". Only bad() is reachable; the good* / io.c helper routines present in
//! the binary are never called from the entry point.

use std::io::Read;

/// printLine @ 001012dc: puts(line) when line != NULL.
/// `println!` emits the text followed by '\n', matching puts().
fn print_line(line: &str) {
    println!("{}", line);
}

/// printIntLine @ 0010132f: printf("%d\n", val).
fn print_int_line(val: i32) {
    println!("{}", val);
}

/// Emulates a single `fscanf(stdin, "%d", &out)` against C semantics:
/// skip leading whitespace, accept an optional sign, then decimal digits.
/// Returns the parsed i32, or None on no-match / EOF (caller then leaves the
/// destination unchanged, exactly like fscanf leaving `data` at its init value).
fn fscanf_int() -> Option<i32> {
    let mut stdin = std::io::stdin();
    let mut byte = [0u8; 1];
    let mut value: i64 = 0;
    let mut negative = false;
    let mut seen_digit = false;

    // Skip whitespace, then read the first significant byte.
    loop {
        match stdin.read(&mut byte) {
            Ok(0) | Err(_) => return None, // EOF or error before any token
            Ok(_) => {
                let c = byte[0];
                if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' || c == 0x0b || c == 0x0c {
                    continue;
                }
                match c {
                    b'-' => {
                        negative = true;
                        break;
                    }
                    b'+' => break,
                    b'0'..=b'9' => {
                        value = (c - b'0') as i64;
                        seen_digit = true;
                        break;
                    }
                    _ => return None, // non-numeric: %d fails to match
                }
            }
        }
    }

    // Consume the remaining digit run.
    loop {
        match stdin.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let c = byte[0];
                if c.is_ascii_digit() {
                    value = value * 10 + (c - b'0') as i64;
                    seen_digit = true;
                } else {
                    break; // pushback semantics are irrelevant: only one read occurs
                }
            }
        }
    }

    if !seen_digit {
        return None; // a lone sign with no digit is a match failure
    }
    if negative {
        value = -value;
    }
    // fscanf("%d") stores into a 32-bit int; wrap to i32 to mirror that width.
    Some(value as i32)
}

/// bad @ 001011d9 — CWE-129 / CWE-121.
///
/// Reads an integer index from stdin, verifies only that it is non-negative
/// (no upper bound), then writes into a 10-element stack array at that index.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x10] init 0xffffffff

    // fscanf loop: for (i = 0; i <= 0; i++) -> executes exactly once.
    // On a match data is updated; on no-match/EOF it keeps its value (-1).
    if let Some(v) = fscanf_int() {
        data = v;
    }

    // outer loop: for (j = 0; j <= 0; j++) -> executes exactly once.
    {
        let mut buffer: [i32; 10] = [0; 10]; // [RBP-0x40], 10 * 4 = 40 bytes

        if data >= 0 {
            // buffer[data] = 1 with NO upper-bound check (the defect).
            // In the C binary this is an unchecked store that overflows the
            // stack array for data >= 10. In safe Rust the index is bounds
            // checked: an out-of-range index panics instead of corrupting
            // memory. Index logic is preserved verbatim.
            buffer[data as usize] = 1;

            // for (k = 0; k <= 9; k++) printIntLine(buffer[k]);
            for k in 0..10 {
                print_int_line(buffer[k]);
            }
        } else {
            print_line("ERROR: Array index is negative.");
        }
    }
}

/// main @ 0010128d.
fn main() {
    // The binary calls srand(time(NULL)) here. The seeded C RNG is consumed
    // only by the (unreachable) good-path helpers, so in this OMITGOOD build
    // the seeding has no observable effect. It is intentionally omitted to
    // avoid an external dependency; see translation_notes.md.
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}

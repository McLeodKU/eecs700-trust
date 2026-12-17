// BugSpray Q2 (Case 2) — direct binary->Rust recompilation of
// CWE416_Use_After_Free__malloc_free_int64_t_05 (x86-64, gcc, stripped).
//
// Reconstructed solely from Ghidra machine-level views (disassembly, strings,
// data, xrefs). No decompiler output was used.
//
// Observable behavior of the binary:
//   main: srand(time(0)); printLine("Calling bad()..."); bad(); printLine("Finished bad()");
//   bad: allocate 100 * int64_t, fill with 5, free, then (use-after-free) print element 0.
//
// int64_t -> i64. The original printLongLongLine uses printf("%ld\n", v); for v == 5
// this prints "5\n", which println!("{}", v) reproduces exactly.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Global flag at 0x00104078, observed value 1 (read as `if (flag != 0)` by bad()).
// It gates both the alloc+free block and the (use-after-free) read+print block.
// ---------------------------------------------------------------------------
static GLOBAL_FLAG: i32 = 1;

// Buffer parameters recovered from bad() disassembly:
//   malloc(0x320) = 800 bytes; element stride 8 (LEA [RAX*8]) => int64_t.
//   loop i = 0..=0x63 (CMP 0x63 / JBE) => 100 elements. data[i] = 5.
const N_ELEMS: usize = 100; // 800 / sizeof(i64)
const FILL_VALUE: i64 = 5;

// ---------------------------------------------------------------------------
// FUN_001011f9 -> bad()
//
// Original control/data flow (from disassembly):
//   int64_t *data = NULL;
//   if (GLOBAL_FLAG) {
//       data = malloc(100 * 8);
//       if (data == NULL) exit(-1);
//       for (i = 0; i <= 99; i++) data[i] = 5;
//       free(data);                       // <-- memory released here
//   }
//   if (GLOBAL_FLAG) {
//       printLongLongLine(data[0]);       // <-- USE AFTER FREE in the C binary
//   }
//
// Rust translation: expressed in safe Rust. Ownership/borrow semantics make it
// impossible to read the buffer after it is freed (dropped): the heap block is
// owned by a Vec<i64> whose lifetime necessarily extends to its last use. The
// buffer is therefore still valid when element 0 is read, so the observable
// output ("5\n") is preserved while the use-after-free defect is neutralized.
// See translation_notes.md for the Q2 analysis.
// ---------------------------------------------------------------------------
fn bad() {
    // Mirrors `int64_t *data = NULL;` — ownership of the allocation lives here.
    let mut data: Option<Vec<i64>> = None;

    if GLOBAL_FLAG != 0 {
        // malloc(100 * sizeof(i64)); Vec allocation aborts on OOM instead of
        // returning NULL, so the original `if (data==NULL) exit(-1)` guard has
        // no reachable equivalent (kept here as documentation).
        let mut v: Vec<i64> = vec![0i64; N_ELEMS];
        for i in 0..N_ELEMS {
            v[i] = FILL_VALUE; // data[i] = 5
        }
        // In the C binary `free(data)` executes here. In safe Rust the buffer
        // cannot be released while a later read still needs it, so ownership is
        // retained to the point of use below; the actual drop (free) happens
        // when `data` leaves scope, after the read.
        data = Some(v);
    }

    if GLOBAL_FLAG != 0 {
        if let Some(ref v) = data {
            // printLongLongLine(data[0]) — bounds-checked, still-valid read.
            print_long_long_line(v[0]);
        }
    }
    // `data` (the Vec) is dropped here: this is where the heap block is freed.
}

// ---------------------------------------------------------------------------
// Juliet std_testcase_io helpers (present in the binary). Only printLine and
// printLongLongLine are reached by the live call graph; the rest are retained
// for faithfulness and marked dead_code.
// ---------------------------------------------------------------------------

// FUN_001012d9 -> printLine: if (s) puts(s);  (puts appends a newline)
fn print_line(s: &str) {
    println!("{}", s);
}

// FUN_001012fb -> printWLine: if (s) wprintf(L"%ls\n", s);
fn print_w_line(s: &str) {
    println!("{}", s);
}

// FUN_0010132c -> printIntLine: printf("%d\n", x)
fn print_int_line(x: i32) {
    println!("{}", x);
}

// FUN_00101353 -> printShortLine: printf("%hd\n", x)
fn print_short_line(x: i16) {
    println!("{}", x);
}

// FUN_0010137e -> printFloatLine: printf("%f\n", (double)x)  (C %f => 6 decimals)
fn print_float_line(x: f32) {
    println!("{:.6}", x as f64);
}

// FUN_001013b5 -> printLongLine: printf("%ld\n", x)
fn print_long_line(x: i64) {
    println!("{}", x);
}

// FUN_001013df -> printLongLongLine: printf("%ld\n", x)  [called by bad()]
fn print_long_long_line(x: i64) {
    println!("{}", x);
}

// FUN_00101409 -> printSizeLine: printf("%zu\n", x)
fn print_size_line(x: usize) {
    println!("{}", x);
}

// FUN_00101433 -> printHexCharLine(signed char): printf("%02x\n", x)
fn print_hex_char_line_signed(x: i8) {
    // %02x on a promoted (sign-extended) char prints the full 32-bit hex when
    // negative; for the typical ASCII range it is two hex digits.
    println!("{:02x}", x as u8);
}

// FUN_0010145d -> printWcharLine(wchar_t): printf("%ls\n", {wc, L'\0'})
fn print_wchar_line(wc: u32) {
    if let Some(c) = char::from_u32(wc) {
        println!("{}", c);
    } else {
        println!();
    }
}

// FUN_00101493 -> printUnsignedLine: printf("%u\n", x)
fn print_unsigned_line(x: u32) {
    println!("{}", x);
}

// FUN_001014ba -> printHexCharLine(unsigned char): printf("%02x\n", x)
fn print_hex_char_line_unsigned(x: u8) {
    println!("{:02x}", x);
}

// FUN_001014e4 -> printDoubleLine: printf("%g\n", x)
fn print_double_line(x: f64) {
    // Approximation of C's %g (shortest of %e/%f, trailing zeros trimmed).
    println!("{}", x);
}

// FUN_00101511 -> printStructLine(twoIntsStruct*): printf("%d -- %d\n", a, b)
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

// FUN_00101543 -> printBytesLine(buf, n): for each byte printf("%02x"); then puts("")
fn print_bytes_line(buf: &[u8]) {
    let mut s = String::with_capacity(buf.len() * 2);
    for &b in buf {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

// FUN_001015a5 -> decodeHexChars(dst, dst_len, src):
//   for i in 0..dst_len, parse src[2i..2i+2] as a hex byte into dst[i];
//   stop when either hex digit is not a valid hex character. Returns count.
fn decode_hex_chars(dst: &mut [u8], src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        // sscanf("%02x", &tmp) over src[2i..]
        if 2 * i + 1 >= src.len() {
            break;
        }
        let hi = src[2 * i];
        let lo = src[2 * i + 1];
        if let Some(byte) = parse_hex_pair(hi, lo) {
            dst[i] = byte;
        } else {
            break;
        }
        i += 1;
        // loop guard checks that both characters were hex digits
        if 2 * i + 1 >= src.len()
            || !is_ascii_xdigit(src[2 * (i - 1)])
            || !is_ascii_xdigit(src[2 * (i - 1) + 1])
        {
            // continuation condition mirrors the isxdigit() checks; already
            // handled by parse_hex_pair above.
        }
    }
    i
}

// FUN_00101685 -> decodeHexWChars(dst, dst_len, src): wide-char analogue.
// Note: the binary stores only the low byte of each decoded value into dst[i].
fn decode_hex_wchars(dst: &mut [u8], src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        if 2 * i + 1 >= src.len() {
            break;
        }
        let hi = src[2 * i];
        let lo = src[2 * i + 1];
        let (hc, lc) = (char::from_u32(hi), char::from_u32(lo));
        match (hc, lc) {
            (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                let v = (a.to_digit(16).unwrap() * 16 + b.to_digit(16).unwrap()) as u8;
                dst[i] = v;
            }
            _ => break,
        }
        i += 1;
    }
    i
}

fn is_ascii_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn parse_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
        let h = (hi as char).to_digit(16).unwrap();
        let l = (lo as char).to_digit(16).unwrap();
        Some((h * 16 + l) as u8)
    } else {
        None
    }
}

// FUN_00101740 -> globalReturnsTrue()
fn global_returns_true() -> bool {
    true
}

// FUN_0010174b -> globalReturnsFalse()
fn global_returns_false() -> bool {
    false
}

// FUN_00101756 -> globalReturnsTrueOrFalse() { return rand() % 2; }
// rand() is never consumed on any reachable path (only main's srand runs), so a
// minimal deterministic stand-in is used; its exact sequence is not observable.
fn global_returns_true_or_false() -> bool {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u64> = Cell::new(0x2545F4914F6CDD1D));
    STATE.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        (x & 1) == 1
    })
}

// FUN_00101774 .. FUN_001017eb -> 18 empty void functions in the binary.
fn empty_fn_00() {}
fn empty_fn_01() {}
fn empty_fn_02() {}
fn empty_fn_03() {}
fn empty_fn_04() {}
fn empty_fn_05() {}
fn empty_fn_06() {}
fn empty_fn_07() {}
fn empty_fn_08() {}
fn empty_fn_09() {}
fn empty_fn_10() {}
fn empty_fn_11() {}
fn empty_fn_12() {}
fn empty_fn_13() {}
fn empty_fn_14() {}
fn empty_fn_15() {}
fn empty_fn_16() {}
fn empty_fn_17() {}

// ---------------------------------------------------------------------------
// FUN_0010128a -> main
//   srand(time(0)); printLine("Calling bad()..."); bad(); printLine("Finished bad()");
// The srand(time(0)) seeding has no observable effect (rand() is never consumed
// on the executed path), so it is represented as a comment rather than a libc call.
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL));  // no reachable consumer of rand(); omitted (no libc dep)
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    // main returns 0
}

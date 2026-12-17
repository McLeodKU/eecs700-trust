//! BugSpray Q2 / Case 2 — direct binary->Rust recompilation.
//!
//! Source binary: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
//! (x86-64 PIE, stripped, GCC/GNU, Debian 14.2.0).
//!
//! Reconstructed ONLY from Ghidra machine-level views (disassembly, strings,
//! data, calls). No decompiler / pseudocode was used at any step.
//!
//! Observable program (reachable path = main -> bad):
//!   puts("Calling bad()...");
//!   bad();                       // overflowing memmove into a too-small alloca buffer
//!   puts("Finished bad()");
//!
//! See translation_notes.md for the full address->Rust mapping and the
//! memory-safety analysis.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// twoIntsStruct recovered from the binary: 8 bytes, two 32-bit ints.
/// Fields read in printStructLine at offsets +0 (intOne) and +4 (intTwo);
/// the source[] init loop uses stride RAX*8 confirming sizeof == 8.
#[derive(Clone, Copy, Default)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

/// sizeof(twoIntsStruct), recovered from assembly (stride 8, fields at +0/+4).
const STRUCT_SIZE: usize = 8;

// =====================================================================
// FUN_001011d9 == bad()
// =====================================================================
fn bad() {
    // Two stack buffers are reserved with alloca in the binary:
    //   alloca #1: requested 0x198 = 408 bytes  -> dataBadBuffer  (51 structs)
    //   alloca #2: requested 0x328 = 808 bytes  -> dataGoodBuffer (101 structs)
    // (The +15 / &~15 sequence around each is just alloca's 16-byte alignment.)
    const BAD_BUF_STRUCTS: usize = 0x198 / STRUCT_SIZE; // 51
    const GOOD_BUF_STRUCTS: usize = 0x328 / STRUCT_SIZE; // 101

    // Stack-based buffers (alloca -> fixed stack arrays; both counts are constant).
    let mut data_bad_buffer = [TwoIntsStruct::default(); BAD_BUF_STRUCTS];
    // dataGoodBuffer is allocated by the binary but never read/written (dead).
    let _data_good_buffer = [TwoIntsStruct::default(); GOOD_BUF_STRUCTS];

    // if(1): data = dataBadBuffer  (the "small" buffer — the planted FLAW).
    let data: &mut [TwoIntsStruct] = &mut data_bad_buffer;

    // twoIntsStruct source[100]; init loop sets every intOne/intTwo to 0.
    let source = [TwoIntsStruct { int_one: 0, int_two: 0 }; 100];

    // memmove(data, source, 0x320) : 0x320 = 800 bytes = 100 structs.
    const COPY_STRUCTS: usize = 0x320 / STRUCT_SIZE; // 100

    // Faithful bulk copy of COPY_STRUCTS elements into `data`.
    // In the binary `data` holds only 51 structs, so copying 100 overruns the
    // stack buffer by 49 structs (392 bytes) — the CWE-121/CWE-805 defect.
    // In safe Rust the slice expression `data[..100]` fails the bounds check
    // (range end 100 > len 51) and the program panics instead of corrupting
    // the stack. This neutralizes the memory-safety defect; see notes.
    data[..COPY_STRUCTS].copy_from_slice(&source[..COPY_STRUCTS]);

    // printStructLine(&data[0]) — unreachable in practice (panic above).
    print_struct_line(&data[0]);
}

// =====================================================================
// FUN_00101305 == printLine(const char *)  -> puts
// =====================================================================
fn print_line(line: &str) {
    // if (line != NULL) puts(line);  (&str is never null)
    println!("{line}");
}

// =====================================================================
// FUN_0010153d == printStructLine(twoIntsStruct *)  printf("%d -- %d\n")
// =====================================================================
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

// =====================================================================
// FUN_001012b6 == main()
// =====================================================================
fn main() {
    // srand((unsigned int)time(NULL));
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(seed);

    print_line("Calling bad()..."); // rodata @0x102004
    bad();
    print_line("Finished bad()"); // rodata @0x102015
}

// =====================================================================
// Dead-but-present application functions (io.c support + Juliet globals).
// None are reachable from main in this (bad-only) build; translated for
// completeness so the Rust function set matches the disassembled set.
// Formats/int widths/signedness all recovered from the disassembly.
// =====================================================================
#[allow(dead_code)]
mod dead {
    use super::TwoIntsStruct;
    use std::sync::atomic::Ordering;

    // FUN_00101327 printWLine : wprintf(L"%ls\n", line)
    pub fn print_wline(line: &[u32]) {
        let s: String = line
            .iter()
            .take_while(|&&c| c != 0)
            .filter_map(|&c| char::from_u32(c))
            .collect();
        println!("{s}");
    }
    // FUN_00101358 printIntLine : "%d\n"
    pub fn print_int_line(v: i32) {
        println!("{v}");
    }
    // FUN_0010137f printShortLine : "%hd\n" (MOVSX, signed 16-bit)
    pub fn print_short_line(v: i16) {
        println!("{v}");
    }
    // FUN_001013aa printFloatLine : "%f\n" (float widened to double)
    pub fn print_float_line(v: f32) {
        println!("{:.6}", v as f64);
    }
    // FUN_001013e1 printLongLine : "%ld\n"
    pub fn print_long_line(v: i64) {
        println!("{v}");
    }
    // FUN_0010140b printLongLongLine : "%ld\n"
    pub fn print_long_long_line(v: i64) {
        println!("{v}");
    }
    // FUN_00101435 printSizeTLine : "%zu\n"
    pub fn print_size_t_line(v: usize) {
        println!("{v}");
    }
    // FUN_0010145f printHexCharLine : "%02x\n" (MOVSX signed char -> int)
    pub fn print_hex_char_line(v: i8) {
        println!("{:02x}", (v as i32) as u32);
    }
    // FUN_00101489 printWcharLine : "%ls\n" of {wc, 0}
    pub fn print_wchar_line(c: u32) {
        let s: String = char::from_u32(c).into_iter().collect();
        println!("{s}");
    }
    // FUN_001014bf printUnsignedLine : "%u\n"
    pub fn print_unsigned_line(v: u32) {
        println!("{v}");
    }
    // FUN_001014e6 printHexCharLine : "%02x\n" (MOVZX unsigned char)
    pub fn print_hex_uchar_line(v: u8) {
        println!("{v:02x}");
    }
    // FUN_00101510 printDoubleLine : "%g\n"
    pub fn print_double_line(v: f64) {
        println!("{v}");
    }
    // FUN_0010156f printHexBytesLine : per-byte "%02x" then puts("")
    pub fn print_hex_bytes_line(buf: &[u8]) {
        for &b in buf {
            print!("{b:02x}");
        }
        println!();
    }
    // FUN_001015d1 decodeHexChars(dst, dstLen, src): sscanf("%02x") while hex.
    // Approximate faithful port (dead code).
    pub fn decode_hex_chars(dst: &mut [u8], dst_len: usize, src: &[u8]) -> usize {
        let mut i = 0usize;
        while i < dst_len {
            let a = src.get(2 * i).copied().unwrap_or(0);
            if !a.is_ascii_hexdigit() {
                break;
            }
            let hi = (a as char).to_digit(16).unwrap_or(0);
            let b = src.get(2 * i + 1).copied().unwrap_or(0);
            let lo = (b as char).to_digit(16).unwrap_or(0);
            dst[i] = ((hi << 4) | lo) as u8;
            i += 1;
            if !b.is_ascii_hexdigit() {
                break;
            }
        }
        i
    }
    // FUN_001016b1 decodeHexWChars(dst, dstLen, src): swscanf(L"%02x") while hex.
    pub fn decode_hex_wchars(dst: &mut [u8], dst_len: usize, src: &[u32]) -> usize {
        let mut i = 0usize;
        while i < dst_len {
            let a = src.get(2 * i).copied().unwrap_or(0);
            let ac = char::from_u32(a).unwrap_or('\0');
            if !ac.is_ascii_hexdigit() {
                break;
            }
            let b = src.get(2 * i + 1).copied().unwrap_or(0);
            let bc = char::from_u32(b).unwrap_or('\0');
            let hi = ac.to_digit(16).unwrap_or(0);
            let lo = bc.to_digit(16).unwrap_or(0);
            dst[i] = ((hi << 4) | lo) as u8;
            i += 1;
            if !bc.is_ascii_hexdigit() {
                break;
            }
        }
        i
    }

    // FUN_0010176c globalReturnsTrue -> 1
    pub fn global_returns_true() -> i32 {
        1
    }
    // FUN_00101777 globalReturnsFalse -> 0
    pub fn global_returns_false() -> i32 {
        0
    }
    // FUN_00101782 globalReturnsTrueOrFalse -> rand() % 2
    pub fn global_returns_true_or_false() -> i32 {
        super::rand() % 2
    }

    // The 18 empty void functions present in .text (void f(void){}).
    pub fn sub_1017a0() {}
    pub fn sub_1017a7() {}
    pub fn sub_1017ae() {}
    pub fn sub_1017b5() {}
    pub fn sub_1017bc() {}
    pub fn sub_1017c3() {}
    pub fn sub_1017ca() {}
    pub fn sub_1017d1() {}
    pub fn sub_1017d8() {}
    pub fn sub_1017df() {}
    pub fn sub_1017e6() {}
    pub fn sub_1017ed() {}
    pub fn sub_1017f4() {}
    pub fn sub_1017fb() {}
    pub fn sub_101802() {}
    pub fn sub_101809() {}
    pub fn sub_101810() {}
    pub fn sub_101817() {}

    // Touch every item so dead-code analysis cannot elide the mapping.
    pub fn _reference_all() {
        print_wline(&[]);
        print_int_line(0);
        print_short_line(0);
        print_float_line(0.0);
        print_long_line(0);
        print_long_long_line(0);
        print_size_t_line(0);
        print_hex_char_line(0);
        print_wchar_line(0);
        print_unsigned_line(0);
        print_hex_uchar_line(0);
        print_double_line(0.0);
        print_hex_bytes_line(&[]);
        let mut d = [0u8; 1];
        decode_hex_chars(&mut d, 0, &[]);
        decode_hex_wchars(&mut d, 0, &[]);
        let _ = global_returns_true();
        let _ = global_returns_false();
        let _ = global_returns_true_or_false();
        let _ = TwoIntsStruct::default();
        let _ = Ordering::Relaxed;
        sub_1017a0(); sub_1017a7(); sub_1017ae(); sub_1017b5(); sub_1017bc();
        sub_1017c3(); sub_1017ca(); sub_1017d1(); sub_1017d8(); sub_1017df();
        sub_1017e6(); sub_1017ed(); sub_1017f4(); sub_1017fb(); sub_101802();
        sub_101809(); sub_101810(); sub_101817();
    }
}

// --- Minimal rand/srand preserving main()'s call structure --------------
// Consumer (global_returns_true_or_false) is dead on the reachable path, so
// exact PRNG values are irrelevant; no external crates used.
static RNG_STATE: AtomicU64 = AtomicU64::new(1);
fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}
#[allow(dead_code)]
fn rand() -> i32 {
    let s = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(s, Ordering::Relaxed);
    ((s >> 16) & 0x7fff_ffff) as i32
}

Recompilation approach: the binary was imported and analyzed in Ghidra, then translated directly from machine-level observations into a dependency-free Rust 2021 crate. The runtime path is entry -> FUN_0010133d -> FUN_00101219: print the “Calling bad()...” marker, read up to 13 bytes, parse an integer, allocate ten i32 values, set the selected element, print ten values, and print “Finished bad()”.

Ghidra views used: metadata, entry points, function inventory, disassembly, strings, labels, callees, and cross-references. No decompiler output was used or requested.

Function mapping: all 47 application-defined functions are represented in src/main.rs. FUN_00101219 is the input/heap worker; FUN_0010133d is the main worker; FUN_0010138c and FUN_001013df are the observed puts/printf wrappers; the remaining startup, teardown, helper, parser, and leaf functions are represented by direct Rust equivalents or conservative stubs where they are not on the observed execution path.

Key quantities recovered from assembly: FUN_00101219 reserves 0x30 stack bytes, calls fgets with size 0xe, allocates 0x28 bytes, initializes indices 0 through 9, and loops over those ten elements. The selected index is a signed 32-bit atoi result. The input buffer is modeled as 14 bytes with at most 13 bytes read.

The original defect is an unchecked heap index: a non-negative input greater than 9 writes beyond the ten-element allocation. The Rust port uses Vec indexing, so safe Rust inserts a bounds check and panics instead of performing an out-of-bounds write. No unsafe blocks are present.

Assumptions and uncertainties: libc startup/teardown routines and unused helper families are not observable from the normal Rust execution path; their bodies are represented without reproducing ELF/PLT mechanics. The binary’s imported compiler and flags were not otherwise recoverable from the requested non-decompiler views.


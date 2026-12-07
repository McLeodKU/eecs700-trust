Translation approach: the stripped x86-64 ELF was translated into a dependency-free Rust 2021 crate. The observable test path prints “Calling bad()...”, allocates 100 zeroed bytes, releases them, and prints “Finished bad()”.

Function mapping: FUN_00101253 is the Rust test-path function; FUN_001011f9 is its allocation/free helper; FUN_001012a2 and the remaining application functions are represented by Rust helpers with address-derived names (initialization/finalization names were normalized where Rust identifiers cannot preserve punctuation). Empty compiler/runtime stubs remain empty.

The original defect is a double free: FUN_001011f9 calls free(__ptr) twice after malloc(100). Safe Rust owns the Vec allocation and drops it once; the second free is represented as a no-op because safe Rust has no double-free operation. No unsafe blocks are used.

Uncertainty: Ghidra identified 47 non-thunk, non-external application-defined functions. Several are ELF initialization/finalization scaffolding or unused formatting/conversion helpers. Their recovered bodies are represented, but only the main test path is exercised.

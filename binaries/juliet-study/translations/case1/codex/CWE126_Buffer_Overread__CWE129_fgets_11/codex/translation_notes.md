Translation approach: the reachable entry path is represented with safe Rust and a fixed four-element i32 array. The program prints “Calling bad()...”, reads one line from stdin, reports negative indexes, otherwise prints the selected array element, then prints “Finished bad()”.

Function mapping: Ghidra names are represented by snake_case Rust functions: entry -> main, FUN_0010129c -> fun_0010129c, FUN_001011e9 -> fun_001011e9, FUN_001012eb and FUN_0010133e -> corresponding helpers. The remaining application-defined functions are represented by corresponding no-op or typed helper functions; the startup/teardown wrappers are _dt_init, fini_0, and dt_fini.

The original defect is an unchecked upper-bound array access after parsing an index. Rust’s array indexing performs bounds checking, so an index >= 4 panics instead of reading beyond the four-element array. No unsafe blocks are used.

The binary’s decompiler output includes startup stubs, printf-family helpers, and hex conversion helpers. Their observable behavior is represented where practical; unused libc-specific setup and wide-character details are simplified to stable Rust equivalents. No external dependencies are required.


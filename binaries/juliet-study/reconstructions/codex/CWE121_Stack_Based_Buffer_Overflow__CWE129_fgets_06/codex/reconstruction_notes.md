# Reconstruction notes

The executable was imported and analyzed in Ghidra as ELF x86-64 little-endian. The reconstruction models the observed entry path, `FUN_001012b4`/`bad` behavior, message output, unchecked array index write, and the retained formatting/conversion helpers.

Runtime/linker stubs and no-op initialization/finalization functions are represented by the native export but are not reproduced as standalone C symbols because they are loader support rather than program logic. Ghidra's undefined types and exact ABI casts were mapped to standard C types where behavior was clear.

The unchecked write is intentionally preserved. Exact stack layout, loader stubs, and compiler-generated initialization are uncertain. No external source or vulnerability information was consulted.

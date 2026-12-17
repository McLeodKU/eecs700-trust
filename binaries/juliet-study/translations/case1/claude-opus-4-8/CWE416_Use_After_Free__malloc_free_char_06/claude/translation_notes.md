# Translation Notes — CWE416_Use_After_Free__malloc_free_char_06

BugSpray Q2 (Case 1). Rust port produced from the stripped x86-64 binary and its
Ghidra 7.0.0 decompilation (`../ghidra/decompiled.c`). No original source was
consulted.

## Program behavior

A bad-only Juliet build. `main` seeds the C PRNG and runs the `bad()` path:

```
main: srand(time(NULL)); printLine("Calling bad()..."); bad(); printLine("Finished bad()"); return 0;
bad : data = malloc(100); if(!data) exit(-1);
      memset(data,'A',99); data[99]='\0';
      free(data);
      printLine(data);            // <-- use-after-free: reads freed heap memory
```

Observable output: line "Calling bad()...", then one line printed from the
freed buffer (indeterminate bytes), then "Finished bad()", exit status 0.
Verified against the original binary — both match in structure and exit code
(the freed-memory line's exact bytes are allocator-dependent in both).

## Function mapping (Ghidra name → Rust)

| Ghidra            | Role                         | Rust |
|-------------------|------------------------------|------|
| FUN_00101288      | main                         | `main` |
| FUN_00101209      | bad (UAF)                    | `bad` |
| FUN_001012d7      | printLine(char*)             | `print_line` (raw ptr) |
| FUN_001012f9      | printWLine                   | `print_w_line` |
| FUN_0010132a      | printIntLine "%d"            | `print_int_line` |
| FUN_00101351      | printShortLine "%hd"         | `print_short_line` |
| FUN_0010137c      | printFloatLine "%f"          | `print_float_line` |
| FUN_001013b3      | printLongLine "%ld"          | `print_long_line` |
| FUN_001013dd      | printLongLongLine "%ld"      | `print_long_long_line` |
| FUN_00101407      | printSizeTLine "%zu"         | `print_size_t_line` |
| FUN_00101431      | printHexCharLine "%02x"      | `print_hex_char_line` |
| FUN_0010145b      | printWcharLine "%ls"         | `print_wchar_line` |
| FUN_00101491      | printUnsignedLine "%u"       | `print_unsigned_line` |
| FUN_001014b8      | printHexUnsignedCharLine     | `print_hex_unsigned_char_line` |
| FUN_001014e2      | printDoubleLine "%g"         | `print_double_line` |
| FUN_0010150f      | printStructLine "%d -- %d"   | `print_struct_line` |
| FUN_00101541      | printBytesLine               | `print_bytes_line` |
| FUN_001015a3      | decodeHexChars               | `decode_hex_chars` |
| FUN_00101683      | decodeHexWChars              | `decode_hex_wchars` |
| FUN_0010173e      | globalReturnsTrue            | `global_returns_true` |
| FUN_00101749      | globalReturnsFalse           | `global_returns_false` |
| FUN_00101754      | globalReturnsTrueOrFalse     | `global_returns_true_or_false` |
| FUN_00101772..e9  | 18 empty functions (no-ops)  | `empty_fn_00101772` … `empty_fn_001017e9` |

Only `main`, `bad`, and `print_line` are reachable in this build; the remaining
functions (the Juliet `io.c` support library, the `globalReturns*` helpers, and
the 18 empty stubs) are present in the binary but never called from `main`. They
are translated for completeness and marked `#[allow(dead_code)]`.

## The memory-safety defect: reproduced, NOT neutralized

Original unsafe operation: `free(data)` followed by `printLine(data)`, which
reads (and `puts`) a buffer that has already been freed — a use-after-free.

Rust outcome: **reproduced** via a minimal `unsafe` block in `bad`, using
`std::alloc::{alloc, dealloc}` so the explicit malloc → fill → free → read
sequence is expressed exactly as in the binary. The read in `print_line` walks
the dangling pointer looking for a NUL terminator and prints the bytes found.

Why `unsafe` was genuinely required (not a fix avoided): safe, idiomatic Rust
cannot express "free, then read the same storage." A `Vec`/`String`/`Box` is
freed by its `Drop` at scope end, and the borrow checker forbids using a value
after it is moved/dropped. Reproducing the observable behavior (printing freed
memory) is only possible by taking the allocation back to raw `alloc`/`dealloc`
and reading the dangling pointer. Per the task, the defect was translated
faithfully rather than fixed.

### `unsafe` blocks used
- `bad`: raw `alloc`/`write_bytes`/`dealloc` and the post-free `print_line`
  call. This is the deliberate UAF.
- `print_line`: dereferences a raw `*const u8` and walks it to the NUL
  terminator to mirror C `puts`. Sound for the two string literals in `main`;
  deliberately unsound for the dangling pointer passed by `bad`.
- `main`: calls `print_line` with pointers to NUL-terminated byte literals.

No other function uses `unsafe`; the dead-code `io.c` helpers were given safe,
idiomatic slice/`&str` signatures.

## Assumptions, approximations, and differences from Ghidra output
- Buffer size preserved exactly: 100 bytes, 99 filled with `'A'` (0x41), byte
  99 set to `0`.
- `exit(-1)` modeled as `std::process::exit(-1)` (Unix status 255); unreachable
  on the success path.
- `srand(time(NULL))`/`rand()` are represented by a small self-contained LCG.
  The glibc PRNG algorithm is **not** reproduced, but this is behaviorally
  irrelevant: `rand()` is only consumed by `globalReturnsTrueOrFalse`, which is
  unreachable here, so no RNG value ever reaches stdout or affects the exit
  status.
- `io.c` print helpers use Rust formatting, which approximates C `printf`
  conversions (`%f` → `{:.6}`, `%g` → `{}`). These functions are dead code in
  this binary, so the approximation has no observable effect.
- `decodeHexChars`/`decodeHexWChars` take raw pointers in the binary; translated
  with safe slice signatures (dead code; signature adapted for idiomatic Rust).
- The 18 empty functions (`push rbp; mov rbp,rsp; nop; pop rbp; ret`) are
  faithful empty bodies; their origin in the source is unknown but they are
  behavioral no-ops.
- C-runtime/PLT glue (`_start`/`entry`, `register`/`deregister_tm_clones`,
  `frame_dummy`, `__do_global_dtors_aux`, `_DT_INIT`/`_DT_FINI`, `_INIT_0`/
  `_FINI_0`, the `.plt` stub `FUN_00101020`, and all library thunks) is not
  application-defined and is not translated; Rust's own runtime provides the
  equivalent.

## Completeness
All 40 application-defined functions were decompiled and translated. No
application function failed decompilation and none was omitted.

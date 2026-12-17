/*
 * BugSpray Q1 reconstruction
 * Target: ap_strcmp_match @ 0x00139e40  (apache2 2.4.37, file offset 0x39e40)
 * Closure: none (self-recursive only; no application-defined callees, no globals, no structs)
 *
 * Independent, compilable C reconstruction derived from the binary and Ghidra's
 * decompiled output. Wildcard pattern matcher: `expected` may contain '*' and '?'.
 * Return values preserved from the binary:
 *   0  -> match
 *  -1  -> no match possible (0xffffffff in the decompiler)
 *   1  -> mismatch at current position
 * and the tail returns (str[x] != '\0') (0 or 1).
 *
 * Memory-handling behavior is preserved exactly: all accesses are raw,
 * NUL-terminated byte reads indexed by a signed int offset, with NO length
 * parameter, NO bounds checks, and NO fortified/libc string calls. Recursion
 * depth is controlled by the '*' segments in `expected`. See reconstruction_notes.md.
 */

/* AP_DECLARE(int) ap_strcmp_match(const char *str, const char *expected)
 * The binary's exported prototype returns int; the Ghidra decompiler widened the
 * return to ulong because the value is produced in EAX/RAX. We keep int and the
 * exact returned values (0, -1, 1). */
int ap_strcmp_match(const char *str, const char *expected)
{
    int x, y;

    for (x = 0, y = 0; expected[y]; ++y, ++x) {
        if ((!str[x]) && (expected[y] != '*'))
            return -1;
        if (expected[y] == '*') {
            while (expected[y] == '*')
                ++y;
            if (!expected[y])
                return 0;
            while (str[x]) {
                int ret;
                if ((ret = ap_strcmp_match(&str[x++], &expected[y])) != 1)
                    return ret;
            }
            return -1;
        }
        else if ((expected[y] != '?') && (str[x] != expected[y]))
            return 1;
    }
    return (str[x] != '\0');
}

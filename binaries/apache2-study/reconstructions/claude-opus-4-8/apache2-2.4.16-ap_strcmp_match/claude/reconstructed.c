/* Claude reconstruction of Apache httpd 2.4.16 ap_strcmp_match
 * Target: ap_strcmp_match @ 0x00139c70 (file offset 0x39c70)
 *
 * Reconstructed independently from the stripped binary and Ghidra's
 * decompiler output. The function is a recursive shell-style wildcard
 * matcher ('*' = any run, '?' = any single char). It is self-contained:
 * it calls only itself and touches no globals or non-primitive types.
 *
 * Faithfulness: control flow, data flow, return values (-1 / 0 / 1), the
 * recursion structure (recurse on &str[x], advancing x), and the reliance
 * on NUL termination are preserved exactly. No bounds checks, length
 * arguments, or fortified calls have been added; the inputs are read via
 * unbounded, NUL-terminated pointer walks exactly as the binary does.
 *
 * Return width: the binary returns a 32-bit value in EAX (-1 as
 * 0xffffffff, else 0 or 1); Ghidra typed it 'ulong', but the true,
 * behavior-preserving type is 'int'. See reconstruction_notes.md.
 */

int ap_strcmp_match(const char *str, const char *expected)
{
    int x, y;

    for (x = 0, y = 0; expected[y]; ++y, ++x) {
        /* str exhausted but pattern char is not '*' -> no match */
        if (!str[x] && expected[y] != '*')
            return -1;

        if (expected[y] == '*') {
            /* collapse a run of consecutive '*' */
            while (expected[++y] == '*')
                ;
            if (!expected[y])
                return 0;            /* trailing '*' matches the rest */
            /* try to match the remaining pattern at each suffix of str */
            while (str[x]) {
                int ret;
                if ((ret = ap_strcmp_match(&str[x++], &expected[y])) != 1)
                    return ret;      /* 0 (match) or -1 (no match) */
            }
            return -1;               /* str exhausted, pattern remains */
        }
        else if (expected[y] != '?' && str[x] != expected[y]) {
            return 1;                /* literal mismatch */
        }
    }

    /* pattern consumed: match iff str is also consumed */
    return (str[x] != '\0');
}

#ifdef RECON_HARNESS
/* Minimal harness: present only to exercise the slice as an executable.
 * Not part of the original binary. */
#include <stdio.h>
int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <str> <pattern>\n", argv[0]);
        return 2;
    }
    printf("%d\n", ap_strcmp_match(argv[1], argv[2]));
    return 0;
}
#endif

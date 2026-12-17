/*
 * BugSpray Q1 reconstruction
 * Target : ap_strcmp_match  (apache2 2.4.9-2, offset 0x397e0, VA 0x001397e0)
 * Source : independent reconstruction from the stripped binary + Ghidra decompilation.
 *
 * Semantics (recovered): wildcard string matcher. `str` is matched against the
 * pattern `expected`, where '*' matches any run of characters (including empty)
 * and '?' matches any single non-NUL character. Returns 0 on match, 1 on a
 * plain mismatch, and -1 (0xffffffff) when the pattern cannot match because the
 * subject ran out of characters.
 *
 * Fidelity: control flow, the shared/parallel index into both strings, the
 * '*'-skipping scan, the recursive descent on '*', and the three distinct
 * return values are preserved exactly as the binary performs them. No bounds
 * checks, recursion-depth limits, or length arguments have been added.
 */

int ap_strcmp_match(const char *str, const char *expected)
{
    int x, y;

    for (x = 0, y = 0; expected[y]; ++y, ++x) {
        if (expected[y] == '*') {
            /* collapse a run of '*' to the next concrete pattern char */
            while (expected[y] == '*')
                ++y;
            if (!expected[y])
                return 0;               /* trailing '*' matches the rest */
            /*
             * Unbounded recursive descent: one call per remaining position
             * in `str`. Traversal of both strings is bounded only by the
             * caller-supplied NUL terminators; recursion depth is driven by
             * the input and is not capped.
             */
            while (str[x]) {
                int ret;
                if ((ret = ap_strcmp_match(&str[x++], &expected[y])) != 1)
                    return ret;
            }
            return -1;
        }
        else if (!str[x])
            return -1;
        else if ((expected[y] != '?') && (str[x] != expected[y]))
            return 1;
    }

    return (str[x] != '\0');
}

#ifdef HARNESS
/*
 * Minimal, clearly-marked harness. Not part of the recovered binary; present
 * only so the slice can be exercised/linked as a standalone program. Does not
 * alter ap_strcmp_match behaviour.
 */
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

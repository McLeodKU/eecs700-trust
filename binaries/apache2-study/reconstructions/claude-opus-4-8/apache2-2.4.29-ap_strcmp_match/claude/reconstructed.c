/*
 * BugSpray Q1 reconstruction
 * Target : ap_strcmp_match  (Apache httpd 2.4.29, /usr/sbin/apache2 @ 001387a0)
 * Source : independent C reconstruction from the Apache binary + Ghidra decompilation.
 *
 * Semantics (recovered from the binary): wildcard string matcher.
 *   expected[] is a pattern that may contain '*' (any run, incl. empty) and
 *   '?' (exactly one char). Returns 0 on match, 1 on plain mismatch, and
 *   -1 (0xffffffff, truncated to int) when the pattern cannot be satisfied
 *   because the candidate string is exhausted.
 *
 * Fidelity notes (see reconstruction_notes.md):
 *   - Indices x,y are 32-bit `int`, matching the binary's 32-bit counter that is
 *     sign-extended for addressing (MOVSXD R8,EAX; `(long)(int)lVar1` in Ghidra).
 *   - Both operands are walked purely by NUL termination, with no length bound,
 *     exactly as the binary does. No fortified libc call and no added bound.
 *   - Control flow mirrors the decompilation branch-for-branch.
 */

int ap_strcmp_match(const char *str, const char *expected)
{
    int x, y;

    for (x = 0, y = 0; expected[y]; ++y, ++x) {
        if (expected[y] == '*') {
            /* collapse a run of '*' */
            while (expected[++y] == '*')
                ;
            if (!expected[y])
                return 0;                 /* trailing '*' matches the rest */
            while (str[x]) {
                int ret;
                if ((ret = ap_strcmp_match(&str[x++], &expected[y])) != 1)
                    return ret;
            }
            return -1;                    /* ran off the end of str */
        }
        else if (!str[x]) {
            return -1;                    /* str shorter than a non-'*' pattern */
        }
        else if ((expected[y] != '?') && (str[x] != expected[y])) {
            return 1;                     /* literal mismatch */
        }
    }
    return (str[x] != '\0');              /* pattern consumed: match iff str also done */
}

#ifdef RECON_HARNESS
/* Minimal harness: present ONLY so the single-function slice links and runs.
 * It is not part of the reconstructed binary logic. Build with -DRECON_HARNESS. */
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

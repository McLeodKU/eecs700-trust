/*
 * Claude reconstruction of Apache httpd 2.4.43 ap_strcmp_match
 *   target: ap_strcmp_match @ 0x0013a060 (file offset 0x3a060)
 *   source: the apache2 binary + Ghidra 7.0.0 decompiler output
 *
 * This is a faithful, independent reconstruction of the decompiled slice.
 * It is NOT a copy of Ghidra's output: variables are renamed and the control
 * flow is expressed in idiomatic C, but the data flow, comparisons, index
 * arithmetic (including the truncating (int) casts the binary performs on the
 * accumulated long index), buffer-read behavior, and self-recursion are
 * preserved exactly as the binary executes them.
 *
 * Closure: none. ap_strcmp_match's only callee is itself; it references no
 * globals, no application structs, and no libc/APR routines (it operates on
 * raw NUL-terminated byte strings with hand-written loops).
 *
 * Signature: the binary returns its result in EAX as a 32-bit value taking
 * the values 0 (match), 1 (no match at this position), and 0xffffffff / -1
 * ("no match, and the pattern cannot be satisfied"). Ghidra widened the
 * return to ulong but every live value is a 32-bit int, so `int` is faithful.
 * The two string arguments arrive in RDI (string) and RSI (expression).
 *
 * MEMORY SAFETY (preserved, not fixed): every access to `str`/`expected`
 * below is an unbounded read that relies solely on NUL termination; there is
 * no length parameter and no bound check. A non-NUL-terminated argument is
 * read out of bounds. The '*' branch recurses once per candidate suffix with
 * no depth limit. Both behaviors are reproduced here unchanged; no bound,
 * guard, or fortified call has been added.
 */

/* ---- target function (and its entire closure) ---- */

int ap_strcmp_match(const char *str, const char *expected)
{
    long i;            /* lVar4: accumulated index into both strings (long) */
    char c;            /* cVar5: current expression character               */
    const char *p1;    /* pcVar1                                            */
    const char *p2;    /* pcVar2                                            */
    int rv;            /* uVar3: result of the recursive call               */

    c = *expected;
    if (c == '\0') {
        /* empty expression: matches iff the string is also empty */
        return (*str != '\0');          /* 0 if both empty, else 1 */
    }

    i = 0;
    for (;;) {
        if (str[i] == '\0')
            break;                      /* string ended */
        if (c == '*')
            goto star;
        if (str[i] != c && c != '?')
            return 1;                   /* literal mismatch */
        i = i + 1;
        c = expected[i];
        if (c == '\0')
            return (str[i] != '\0');    /* expression ended: match iff string did too */
    }

    /* string ended before the expression did */
    if (c != '*')
        return -1;                      /* 0xffffffff */

star:
    /* skip a run of '*' in the expression */
    p1 = expected + (long)(int)i + 1;
    do {
        p2 = p1;
        p1 = p2 + 1;
    } while (*p2 == '*');

    if (*p2 == '\0')
        return 0;                       /* trailing '*' matches the rest */

    /* try to match the remaining expression against each suffix of the string */
    c  = str[(int)i];
    p1 = str + (int)i;
    for (;;) {
        if (c == '\0')
            return -1;                  /* 0xffffffff */
        rv = ap_strcmp_match(p1, p2);
        if (rv != 1)
            break;
        c  = p1[1];
        p1 = p1 + 1;
    }
    return rv;
}

/* ---- optional minimal standalone harness (benign; not built by default) ----
 * Compile with -DAP_STRCMP_MATCH_HARNESS to get an entry point. Used only to
 * exercise the slice for compilation/linking; it performs no untrusted input
 * handling and is not a trigger for the unsafe behavior.
 */
#ifdef AP_STRCMP_MATCH_HARNESS
#include <stdio.h>
int main(int argc, char **argv)
{
    const char *s = (argc > 1) ? argv[1] : "index.html";
    const char *e = (argc > 2) ? argv[2] : "index.*";
    printf("ap_strcmp_match(%s, %s) = %d\n", s, e, ap_strcmp_match(s, e));
    return 0;
}
#endif

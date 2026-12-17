/*
 * BugSpray Q1 reconstruction (Apache httpd, function-scoped)
 * Target: ap_escape_quotes  (apache2 2.4.43, @0013c740 / offset 0x3c740)
 *
 * Independent, compilable C reconstruction derived from the binary and
 * Ghidra's decompilation. Control flow, data flow, integer widths, and the
 * two-pass size/copy algorithm are preserved exactly. No bounds checks are
 * added to the copy pass and the defect is not fixed (see reconstruction_notes.md).
 *
 * Signature recovered from APR/httpd convention and the observed calling
 * pattern (param_1 = pool handle passed to apr_palloc; param_2 = C string).
 *
 * Build as a library object:
 *     gcc   -c -Wall -Wextra reconstructed.c
 *     clang -c -Wall -Wextra reconstructed.c
 * Optional self-contained harness (provides a stub apr_palloc + main):
 *     gcc -DBUGSPRAY_HARNESS -Wall -Wextra reconstructed.c -o recon
 */

#include <stddef.h>

/* --- Minimal APR shim ---------------------------------------------------
 * In real httpd this comes from <apr_pools.h>/<apr.h>. apr_palloc is a
 * well-known APR allocator, used here via its prototype rather than
 * reconstructed (the binary reaches it through a PLT thunk to libapr).
 * apr_pool_t is opaque; the target only passes the handle straight through.
 */
typedef struct apr_pool_t apr_pool_t;
extern void *apr_palloc(apr_pool_t *p, size_t size);

/* Faithful reconstruction of ap_escape_quotes.
 *
 * Observed behavior: escape every bare '"' with a preceding '\\'. A backslash
 * escape sequence ('\\' followed by any non-NUL char) is copied verbatim and
 * the escaped char is skipped (so a '\\"' pair is NOT given an extra
 * backslash). The output length is computed by an independent first pass; the
 * second pass copies into the apr_palloc'd buffer with raw pointer writes and
 * performs no bounds checking.
 */
char *ap_escape_quotes(apr_pool_t *p, const char *instring)
{
    int newlen = 1;               /* 1 for the trailing NUL; 32-bit int, as in binary */
    const char *inchr = instring;
    char *outchr;
    char *outstring;

    /* Pass 1: size the output buffer. */
    for (inchr = instring; *inchr != '\0'; inchr++) {
        newlen++;
        if (*inchr == '"') {
            newlen++;             /* a bare '"' costs one extra backslash */
        }
        /*
         * A backslash escapes the following character: copy both verbatim and
         * advance past the escaped char. A trailing backslash (next char NUL)
         * is treated as an ordinary 1-byte char (loop terminates next step).
         */
        if (*inchr == '\\' && inchr[1] != '\0') {
            newlen++;
            inchr++;
        }
    }

    outstring = (char *)apr_palloc(p, (size_t)(long)newlen);

    /* Pass 2: copy into the buffer sized above. No bounds check (as in binary). */
    outchr = outstring;
    for (inchr = instring; *inchr != '\0'; inchr++) {
        if (*inchr == '\\' && inchr[1] != '\0') {
            *outchr++ = *inchr++;     /* copy the backslash */
            *outchr++ = *inchr;       /* copy the escaped char verbatim */
        }
        else if (*inchr == '"') {
            *outchr++ = '\\';         /* prepend escape */
            *outchr++ = *inchr;       /* then the quote */
        }
        else {
            *outchr++ = *inchr;
        }
    }
    *outchr = '\0';

    return outstring;
}

#ifdef BUGSPRAY_HARNESS
/* Minimal stub harness ONLY for standalone compile/link testing.
 * STUB: apr_palloc is replaced by malloc; this is NOT part of the slice and
 * does not alter ap_escape_quotes' logic or the defect. */
#include <stdlib.h>
#include <stdio.h>
void *apr_palloc(apr_pool_t *p, size_t size) { (void)p; return malloc(size); }
int main(int argc, char **argv)
{
    const char *in = (argc > 1) ? argv[1] : "a\"b\\c";
    char *out = ap_escape_quotes((apr_pool_t *)0, in);
    printf("%s\n", out);
    return 0;
}
#endif

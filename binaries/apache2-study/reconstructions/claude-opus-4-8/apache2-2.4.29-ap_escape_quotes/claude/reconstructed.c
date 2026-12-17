/*
 * BugSpray Q1 reconstruction -- Apache httpd 2.4.29
 * Target: ap_escape_quotes @ 0x3ae90 (binary base 0x100000 -> 0x13ae90)
 *
 * Independent, compilable C reconstruction produced from the binary and
 * Ghidra's decompilation. It reproduces the two-pass algorithm the binary
 * performs: (1) a sizing pass that computes an int length, (2) a single
 * apr_palloc of (length + 1) bytes, (3) an unbounded hand-rolled copy pass.
 *
 * Fidelity goals (see reconstruction_notes.md):
 *   - sizing counter kept as `int` (binary uses 32-bit ECX/ESI);
 *   - allocation size is exactly `newlen + 1`;
 *   - copy pass performs raw pointer writes with NO bounds check, exactly as
 *     the binary does. The unsafe operation is preserved, not neutralized.
 *
 * The APR allocator is a well-known library routine; per the task it is used
 * via its interface rather than reconstructed. A minimal STUB allocator and a
 * STUB apr_pool_t are provided ONLY so the slice compiles and can be exercised
 * standalone. They are clearly marked and are not part of the target logic.
 */

#include <stddef.h>

/* ---- APR interface (stubbed harness) ------------------------------------ */
/* STUB: real apr_pool_t is an opaque APR structure. */
typedef struct apr_pool_t apr_pool_t;
/* STUB: real apr_palloc allocates `size` bytes from the pool `p`.
 * Faithful standalone stand-in using the C heap so the slice is runnable.
 * This does NOT add any bounds checking to the reconstructed function. */
void *apr_palloc(apr_pool_t *p, size_t size);
/* ------------------------------------------------------------------------- */

char *ap_escape_quotes(apr_pool_t *p, const char *inchr)
{
    int newlen = 0;
    const char *in = inchr;
    char *outchr, *outstring;

    /*
     * Pass 1: compute the length of the escaped output.
     *   - every character contributes 1;
     *   - a '"' contributes an extra 1 (it will be prefixed with '\\');
     *   - a '\\' followed by a non-NUL character contributes an extra 1 and
     *     consumes (skips) that following character, copying the pair verbatim.
     * Matches the binary's ECX arithmetic exactly, including that a '\\' which
     * is the final character is counted as a single plain byte.
     */
    while (*in != '\0') {
        newlen += 1;
        if (*in == '"') {
            newlen += 1;
        }
        if (*in == '\\' && in[1] != '\0') {
            newlen += 1;
            ++in;                 /* skip the escaped character */
        }
        ++in;
    }

    outstring = (char *)apr_palloc(p, newlen + 1);

    /*
     * Pass 2: copy with escaping. Raw pointer walk, no bound on outchr --
     * identical to the binary. Correctness depends entirely on pass 1 and
     * pass 2 agreeing on the output length; nothing here clamps the writes.
     */
    in = inchr;
    outchr = outstring;
    while (*in != '\0') {
        if (*in == '\\' && in[1] != '\0') {
            *outchr++ = *in++;    /* copy the backslash */
            *outchr++ = *in++;    /* copy the escaped char verbatim */
        }
        else if (*in == '"') {
            *outchr++ = '\\';     /* escape the quote */
            *outchr++ = *in++;
        }
        else {
            *outchr++ = *in++;
        }
    }
    *outchr = '\0';

    return outstring;             /* RAX = apr_palloc buffer (binary ABI) */
}

/* ---- Minimal harness (STUB) --------------------------------------------- */
#ifdef RECON_HARNESS
#include <stdlib.h>
#include <stdio.h>

void *apr_palloc(apr_pool_t *p, size_t size) {
    (void)p;
    return malloc(size);          /* STUB: no fortification, no bounds added */
}

int main(int argc, char **argv) {
    const char *s = (argc > 1) ? argv[1] : "a\"b\\c";
    char *out = ap_escape_quotes((apr_pool_t *)0, s);
    printf("%s\n", out);
    return 0;
}
#endif

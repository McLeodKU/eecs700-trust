/*
 * BugSpray Q1 - Claude reconstruction of Apache httpd 2.4.9 ap_escape_quotes.
 *
 * Target: ap_escape_quotes @ 0013b9a0 (file offset 0x3b9a0), x86-64.
 * Reconstructed independently from the binary and Ghidra's decompilation.
 *
 * Fidelity goals: identical two-pass control/data flow, identical escaping
 * semantics, identical integer widths (32-bit length accumulator sign-
 * extended to the 64-bit apr_palloc size argument, matching the binary's
 * MOVSXD), the real apr_palloc allocator (no fortified / bounded variant),
 * and NO added bounds checks in the fill pass. The memory-unsafe pattern is
 * preserved exactly (see reconstruction_notes.md).
 *
 * Signature: the binary leaves the untouched apr_palloc result in RAX at
 * RET (RCX is the moving write cursor), so the function returns char* (the
 * start of the freshly allocated buffer). Ghidra typed the return as void;
 * see notes for this discrepancy.
 *
 * Build as a library slice (default) or with a harness+stub:
 *   gcc -c reconstructed.c                       (object only)
 *   gcc -DAP_ESCAPE_QUOTES_HARNESS reconstructed.c -o harness
 */

#include <stddef.h>

/* ---- APR surface used by the slice (well-known APR, via header) --------- */
typedef struct apr_pool_t apr_pool_t;   /* opaque, as in apr_pools.h */
typedef size_t apr_size_t;

#ifdef AP_ESCAPE_QUOTES_HARNESS
/* Minimal STUB standing in for apr_palloc (APR pool allocator). Marked as a
 * stub: real apr_palloc bump-allocates from a pool. A plain malloc preserves
 * "allocate exactly this many bytes, no bounds tracking" semantics, which is
 * all the defect analysis depends on. */
#include <stdlib.h>
static void *apr_palloc(apr_pool_t *p, apr_size_t size) {
    (void)p;
    return malloc(size);
}
#else
/* Library-slice mode: declare the real APR symbol; resolved at link time. */
extern void *apr_palloc(apr_pool_t *p, apr_size_t size);
#endif

/* ---- Reconstructed target function -------------------------------------- */
char *ap_escape_quotes(apr_pool_t *p, const char *instring)
{
    const char *inchr;
    char       *outstring;   /* RAX: untouched allocation base, returned */
    char       *out;         /* moving write cursor (RCX in asm)          */
    char       *outchr;      /* lookahead / snapshot cursor               */
    char        c;
    int         count;       /* 32-bit running output length (iVar3)      */
    int         newcount;    /* 32-bit next output length  (iVar6)        */
    long        outlen;      /* sign-extended size handed to apr_palloc   */

    /* Pass 1: size the output, counting a '\' + next char as a copied pair
     * and an unescaped '"' as the 2-byte sequence \" . */
    c = *instring;
    newcount = 1;
    if (c == '\0') {
        outlen = 1;
    } else {
        inchr = instring;
        count = 0;
        do {
            newcount = count + 1;
            if (c == '"') {
                newcount = count + 2;
                c = inchr[1];
            } else if (c == '\\') {
                if (inchr[1] == '\0')
                    break;              /* trailing backslash */
                c = inchr[2];
                newcount = count + 2;
                inchr = inchr + 1;      /* skip the escaped char */
            } else {
                c = inchr[1];
            }
            inchr = inchr + 1;
            count = newcount;
        } while (c != '\0');
        outlen = (long)(newcount + 1);  /* +1 for NUL; sign-extend (MOVSXD) */
    }

    /* Pass 2: allocate and fill. No bounds checking: safety relies entirely
     * on pass 1 having produced a large-enough length. */
    outstring = (char *)apr_palloc(p, (apr_size_t)outlen);
    out = outstring;
    inchr = instring;

    for (; c = *inchr, outchr = out, c != '\0'; inchr = inchr + 1) {
        if (c == '\\') {
            if (inchr[1] != '\0') {
                out[0] = '\\';
                out[1] = inchr[1];      /* copy escaped char verbatim */
                outchr = out + 2;
                inchr  = inchr + 2;
                c = *inchr;
                goto escape_check;
            }
            c = '\\';                   /* lone trailing backslash */
        } else {
escape_check:
            if (c == '"') {
                *outchr = '\\';         /* escape the quote */
                outchr = outchr + 1;
                c = *inchr;
            }
            out = outchr;
            if (c == '\0')
                break;
        }
        *out = c;
        out = out + 1;
    }
    *outchr = '\0';
    return outstring;
}

#ifdef AP_ESCAPE_QUOTES_HARNESS
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    const char *in = (argc > 1) ? argv[1] : "a\"b\\c";
    char *out = ap_escape_quotes((apr_pool_t *)0, in);
    printf("in =[%s]\nout=[%s] (len=%zu)\n", in, out, strlen(out));
    free(out);
    return 0;
}
#endif

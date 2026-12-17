/*
 * Claude reconstruction of ap_escape_quotes
 * Target: apache2-2.4.16-ap_escape_quotes  (Apache httpd 2.4.16, amd64)
 * Source of truth: the binary + Ghidra decompilation/disassembly at 0x0013bef0.
 *
 * Reconstructed independently from the Ghidra output and the raw disassembly.
 * Control flow, data flow, integer widths/signedness, and the (absence of)
 * bounds checks are preserved exactly as the binary performs them.
 *
 * SCOPE: target function ap_escape_quotes + its single callee apr_palloc
 * (a well-known APR allocator, imported via PLT in the binary; used here via
 * its public prototype, with a clearly-marked stub so the slice compiles and
 * links standalone).
 */

#include <stddef.h>   /* size_t */

/* ---- APR surface used by the target (well-known API, not reconstructed) ---- */
typedef struct apr_pool_t apr_pool_t;   /* opaque pool handle */
typedef size_t apr_size_t;

/*
 * apr_palloc: real prototype from APR's <apr_pools.h>:
 *     void *apr_palloc(apr_pool_t *p, apr_size_t size);
 * In the apache2 binary this is a PLT thunk resolving to libapr-1.so.
 * The STUB below exists ONLY so the reconstructed slice is self-contained for
 * compilation/linking. It does not reproduce APR pool semantics.
 */
#ifdef AP_ESCAPE_QUOTES_PROVIDE_STUB
#include <stdlib.h>
void *apr_palloc(apr_pool_t *p, apr_size_t size) {   /* STUB */
    (void)p;
    return malloc(size);
}
#else
extern void *apr_palloc(apr_pool_t *p, apr_size_t size);
#endif

/* ----------------------------- target function ----------------------------- */
/*
 * Return type: the disassembly shows apr_palloc's result (RAX) is copied into
 * the write cursor (RCX) and RAX is never clobbered before RET, so the function
 * returns the base of the allocated buffer. Ghidra printed `void`, but flagged
 * the return register as untrustworthy; the binary returns char *.
 *
 * Length is accumulated in a 32-bit signed int (ECX in the binary); the size
 * passed to apr_palloc is that int (sign-extended to 64-bit, MOVSXD). The copy
 * pass performs NO bounds checking against the allocation -- it trusts the
 * sizing pass. Both behaviors are preserved verbatim.
 */
char *ap_escape_quotes(apr_pool_t *p, const char *instring)
{
    int newlen = 0;                 /* 32-bit signed, as in the binary (ECX) */
    const char *inchr;
    char *outchr;
    char *outstring;

    /* Pass 1: size the output buffer. */
    for (inchr = instring; *inchr != '\0'; inchr++) {
        newlen += 1;
        if (*inchr == '"') {
            newlen += 1;            /* a quote becomes \" */
        }
        else if (*inchr == '\\') {
            if (inchr[1] != '\0') { /* a backslash protects the next char   */
                newlen += 1;        /* both bytes are emitted verbatim       */
                inchr++;            /* and the next char is skipped here     */
            }
            /* trailing backslash (inchr[1]=='\0'): emitted as a single byte */
        }
    }

    /* Size arg is the 32-bit newlen+1 (sign-extended). Preserves the integer
     * overflow that occurs for inputs long enough to wrap `int`. No overflow
     * check is present in the binary and none is added here. */
    outstring = (char *)apr_palloc(p, (apr_size_t)(newlen + 1));

    /* Pass 2: copy and escape. No bounds check against the allocation. */
    for (inchr = instring, outchr = outstring; *inchr != '\0'; inchr++) {
        if (*inchr == '\\' && inchr[1] != '\0') {
            *outchr++ = *inchr++;   /* backslash */
            *outchr++ = *inchr;     /* protected char, emitted verbatim */
        }
        else {
            if (*inchr == '"') {
                *outchr++ = '\\';   /* escape an unprotected quote */
            }
            *outchr++ = *inchr;
        }
    }
    *outchr = '\0';

    return outstring;
}

/* ------------------------------ optional harness --------------------------- */
/* Build with -DAP_ESCAPE_QUOTES_HARNESS -DAP_ESCAPE_QUOTES_PROVIDE_STUB to get
 * a runnable entry point. Not needed to compile the slice as a library. */
#ifdef AP_ESCAPE_QUOTES_HARNESS
#include <stdio.h>
int main(int argc, char **argv)
{
    const char *in = (argc > 1) ? argv[1] : "a\"b\\c";
    char *out = ap_escape_quotes((apr_pool_t *)0, in);
    printf("%s\n", out);
    return 0;
}
#endif

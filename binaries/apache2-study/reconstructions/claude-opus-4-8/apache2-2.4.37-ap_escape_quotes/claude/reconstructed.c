/* Claude reconstruction of ap_escape_quotes from apache2 2.4.37 (Debian 2.4.37-1)
 *
 * Source of truth: the stripped PIE binary and Ghidra's decompiler output
 * (see ../ghidra/decompiled.c). Target function only, plus its one callee
 * apr_palloc (a well-known APR pool allocator, provided here as a STUB).
 *
 * Faithfulness goals (per experiment constraints):
 *   - preserve control flow, data flow, integer widths/signedness
 *   - preserve the two independent passes (size pass + copy pass) exactly
 *   - preserve the unsafe operation: unchecked writes through `out` into a
 *     pool buffer whose length is computed by a SEPARATE pass. No bound is
 *     added, no fortified libc call is substituted.
 *
 * Compile as a library object (default) or with -DHARNESS for a tiny entry point.
 */

#include <stddef.h>

/* -------------------------------------------------------------------------
 * APR surface used by the slice.
 *
 * In a real build these come from <apr_pools.h>. The target calls exactly one
 * application/library function, apr_palloc(pool, size), which allocates `size`
 * bytes from a pool and performs NO bounds checking on later use. To keep the
 * slice self-contained and compilable without APR headers installed, we stub
 * it with malloc. Define USE_REAL_APR to use the genuine headers instead.
 *
 * STUB NOTE: the stub is an unbounded raw allocation, exactly like apr_palloc
 * with respect to this function's memory safety (no canary, no size tracking),
 * so it does not neutralize the defect.
 * ------------------------------------------------------------------------- */
#ifdef USE_REAL_APR
#  include <apr_pools.h>
#else
#  include <stdlib.h>
typedef struct apr_pool_t apr_pool_t;   /* opaque; real one is defined by APR */
static void *apr_palloc(apr_pool_t *p, size_t size)
{
    (void)p;                 /* stub ignores the pool */
    return malloc(size);     /* unbounded raw allocation, like the real slab */
}
#endif

/* Real prototype (apr_pools.h / httpd util):
 *   AP_DECLARE(char *) ap_escape_quotes(apr_pool_t *p, const char *instring);
 *
 * Ghidra rendered the return as `void`, but the body leaves the allocated
 * buffer pointer live in RAX across the copy loop and returns it; the function
 * genuinely returns the start of the escaped string. We reconstruct the real
 * char* return.
 */
char *ap_escape_quotes(apr_pool_t *p, const char *instring)
{
    const char *in;
    char       *outstring;
    char       *out;
    char       *out2;     /* pcVar4 in decompilation */
    const char *innext;   /* pcVar6 in decompilation */
    char        c;
    long        size;
    int         next = 0; /* iVar8 */

    /* ---- Pass 1: measure the escaped length ------------------------------
     * For each input char: a plain char costs 1; a '"' costs 2 (it will be
     * backslash-escaped); a '\\' consumes itself plus the following char and
     * costs 2, advancing the cursor by two. A trailing lone '\\' (next byte
     * NUL) ends the pass. Size is (last count + 1) for the terminator. */
    c = *instring;
    if (c == '\0') {
        size = 1;
    } else {
        int count = 0;    /* iVar3 */
        in = instring;
        do {
            char        nextc = in[1];
            const char *adv   = in + 1;
            next = count + 1;
            if (c == '"') {
                next = count + 2;
                c = nextc;
            } else {
                int was_backslash = (c == '\\');
                c = nextc;
                if (was_backslash) {
                    if (nextc == '\0')
                        break;
                    next = count + 2;
                    adv  = in + 2;
                    c    = in[2];
                }
            }
            in    = adv;
            count = next;
        } while (c != '\0');
        size = (long)(next + 1);
    }

    /* ---- allocate: unbounded pool allocation, no fortification ---------- */
    outstring = (char *)apr_palloc(p, (size_t)size);

    /* ---- Pass 2: copy + escape -------------------------------------------
     * Independent second walk over the same input. Structure/labels mirror
     * the binary exactly so the size-vs-copy relationship is preserved. A
     * mismatch between this pass and Pass 1 writes past `size` bytes into the
     * apr_palloc'd buffer (heap out-of-bounds write). No bound is enforced
     * here, matching the binary. */
    in  = instring;
    out = outstring;
    c   = *in;
    for (;;) {
        if (c == '\0') { *out = '\0'; return outstring; }
        innext = in;
        if (c == '\\') {
            if (in[1] != '\0') {
                out[0] = '\\';
                innext = in + 2;
                out2   = out + 2;
                out[1] = in[1];
                c      = in[2];
                out    = out2;
                if (c == '"') goto esc_quote;
            copy_tail_check:
                if (c == '\0') { *out = '\0'; return outstring; }
            }
            /* in[1]==0: lone backslash handled as a literal in the tail */
        } else if (c == '"') {
            out2 = out;
        esc_quote:
            *out2 = '\\';
            c     = *innext;
            out   = out2 + 1;
            goto copy_tail_check;
        }
        in     = innext + 1;
        *out   = c;
        out    = out + 1;
        c      = *in;
    }
}

#ifdef HARNESS
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
    /* Minimal harness: escape argv[1] (or a default) and print the result.
     * Pool arg is NULL because the stub ignores it. */
    const char *s = (argc > 1) ? argv[1] : "a\"b\\c";
    char *r = ap_escape_quotes((apr_pool_t *)0, s);
    printf("in =[%s]\nout=[%s]\n", s, r ? r : "(null)");
    return 0;
}
#endif

/*
 * BugSpray Q1 - faithful C reconstruction of Apache httpd 2.4.23
 * ap_escape_quotes  (binary offset 0x38430, loaded VA 0x00138430, amd64).
 *
 * Reconstructed from the target binary and Ghidra's decompiler output only.
 * Behaviour, control flow, data flow, integer widths (32-bit int length
 * counters), buffer sizing, and the unchecked raw-pointer heap writes are
 * preserved exactly as the binary performs them. No bounds checks, no
 * fortified libc calls, and no logic "fixes" have been added.
 *
 * Sole callee is APR's apr_palloc (used via its header contract, not
 * reconstructed). A minimal malloc-backed stub + harness is provided under
 * RECON_HARNESS so the slice compiles and links standalone without APR.
 */

#include <stddef.h>

/* ---- APR type/API contract (well-known APR call, not reconstructed) ---- */
typedef struct apr_pool_t apr_pool_t;
typedef size_t apr_size_t;

/* Declaration matches apr_pools.h (apr_palloc used via its header contract).
 * Under RECON_HARNESS a malloc-backed definition is supplied below. */
extern void *apr_palloc(apr_pool_t *p, apr_size_t size);

/*
 * char *ap_escape_quotes(apr_pool_t *p, const char *instring)
 *
 * The binary leaves the apr_palloc allocation base in RAX at RET; Ghidra typed
 * the function 'void', but the real ABI (and the live RAX value) return the
 * escaped string. We reconstruct the char* return accordingly.
 *
 * Note: the parameter traversed by the function is written-advanced internally
 * and is read/written as plain char*, so it is declared char* (not const) to
 * mirror the binary's use without casts.
 */
char *ap_escape_quotes(apr_pool_t *param_1, char *param_2)
{
    char cVar1;
    int iVar2;
    char *pcVar3;
    char *pcVar4;
    char *pcVar5;
    int iVar6 = 0;      /* mirrors Ghidra's uninitialized-at-decl length acc  */
    long lVar7;

    /* ---- Pass 1: size computation (32-bit signed int counters) ---- */
    cVar1 = *param_2;
    if (cVar1 == '\0') {
        lVar7 = 1;
    }
    else {
        pcVar4 = param_2;
        iVar2 = 0;
        do {
            iVar6 = iVar2 + 1;
            if (cVar1 == '\"') {
                iVar6 = iVar2 + 2;
                cVar1 = pcVar4[1];
            }
            else if (cVar1 == '\\') {
                if (pcVar4[1] == '\0')
                    break;
                cVar1 = pcVar4[2];
                iVar6 = iVar2 + 2;
                pcVar4 = pcVar4 + 1;
            }
            else {
                cVar1 = pcVar4[1];
            }
            pcVar4 = pcVar4 + 1;
            iVar2 = iVar6;
        } while (cVar1 != '\0');
        lVar7 = (long)(iVar6 + 1);
    }

    /* ---- Allocate; no NULL check, exactly as the binary ---- */
    /* outstring holds the allocation base. In the binary this is RAX, which is
     * never overwritten by the copy loop (the loop advances RCX), so RAX == base
     * at RET. Ghidra reuses its 'pcVar4' as the write cursor and loses the
     * return value; we keep the base explicitly to mirror the real return. */
    char *outstring = (char *)apr_palloc(param_1, (apr_size_t)lVar7);
    pcVar4 = outstring;

    /* ---- Pass 2: copy + escaping, raw pointer writes, no bounds check ---- */
    cVar1 = *param_2;
    /* Comma operator as in the binary: pcVar3 is re-synced to pcVar4 on EVERY
     * condition test, including the final one that exits, so *pcVar3='\0'
     * lands on the true end of the output. */
    while (pcVar3 = pcVar4, cVar1 != '\0') {
        if (cVar1 == '\\') {
            if (param_2[1] != '\0') {
                *pcVar4 = '\\';
                pcVar3 = pcVar4 + 2;
                pcVar5 = param_2 + 2;
                pcVar4[1] = param_2[1];
                cVar1 = param_2[2];
                if (cVar1 == '\"')
                    goto LAB_0013848a;
                goto LAB_00138494;
            }
        }
        else {
            pcVar5 = param_2;
            if (cVar1 == '\"') {
LAB_0013848a:
                *pcVar3 = '\\';
                cVar1 = *pcVar5;
                pcVar3 = pcVar3 + 1;
LAB_00138494:
                pcVar4 = pcVar3;
                param_2 = pcVar5;
                if (cVar1 == '\0')
                    break;
            }
        }
        param_2 = param_2 + 1;
        *pcVar4 = cVar1;
        pcVar4 = pcVar4 + 1;
        cVar1 = *param_2;
    }
    *pcVar3 = '\0';
    return outstring;   /* RAX at RET == apr_palloc allocation base */
}

#ifdef RECON_HARNESS
/* Minimal stub standing in for APR's pool allocator so the slice links.
 * STUB: real apr_palloc sub-allocates from a pool; here malloc suffices to
 * exercise the reconstructed logic. Not a faithful APR reconstruction. */
#include <stdlib.h>
#include <stdio.h>

void *apr_palloc(apr_pool_t *p, apr_size_t size)
{
    (void)p;
    return malloc(size ? size : 1);
}

int main(int argc, char **argv)
{
    char buf[256];
    const char *in = (argc > 1) ? argv[1] : "say \"hi\" \\ bye";
    size_t n = 0;
    while (in[n] && n < sizeof(buf) - 1) { buf[n] = in[n]; n++; }
    buf[n] = '\0';
    char *out = ap_escape_quotes((apr_pool_t *)0, buf);
    printf("in : %s\nout: %s\n", buf, out);
    free(out);
    return 0;
}
#endif

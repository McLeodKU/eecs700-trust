/*
 * BugSpray Q1 reconstruction - apache2 2.4.23
 * Target: ap_strcmp_match @ 0x00135e50
 *
 * Reconstructed from the Apache httpd binary and Ghidra's decompiler output.
 * This is a glob-style string matcher: it matches `str` (param_1) against a
 * pattern `expected` (param_2) where '*' matches any sequence (including empty)
 * and '?' matches any single character.
 *
 * Return values (as observed in the binary / native semantics):
 *   -1  : str ran out before the non-'*' pattern was satisfied (mismatch, short)
 *    0  : full match
 *    1  : character mismatch
 *
 * The binary's decompilation reports a `ulong` return and the sentinel
 * 0xffffffff. The code's own test `(int)uVar4 == 1` and the widened -1 sentinel
 * show the underlying value is a 32-bit signed int; this reconstruction uses
 * `int` with -1, which is the faithful native behavior.
 *
 * Closure: self-recursive only. No application-defined callees, no globals,
 * no struct/type dependencies. Inputs are plain NUL-terminated C strings.
 *
 * Faithfulness: control flow, data flow, char signedness, indexing, the
 * recursion, and the (unbounded, bounds-check-free) string reads are preserved
 * exactly as the binary performs them. No bounds were added, no call was
 * fortified, program logic was not altered. The goto-based shape of Ghidra's
 * output is kept to make equivalence auditable.
 */

int ap_strcmp_match(char *param_1, char *param_2)
{
    char cVar1;
    long lVar2;
    char *pcVar3;
    int uVar4;
    char *pcVar5;
    long lVar6;

    cVar1 = *param_2;
    if (cVar1 == '\0') {
        lVar2 = 0;
LAB_match_tail:
        return (param_1[lVar2] != '\0'); /* 1 if str has leftover, else 0 */
    }
    if (*param_1 == '\0') {
        lVar6 = 0;
        if (cVar1 != '*') {
            return -1;
        }
    }
    else {
        if (cVar1 != '*') {
            if ((cVar1 == '?') || (*param_1 == cVar1)) {
                lVar2 = 1;
                do {
                    cVar1 = param_2[lVar2];
                    lVar6 = (long)(int)lVar2;
                    if (cVar1 == '\0') goto LAB_match_tail;
                    pcVar5 = param_1 + lVar2;
                    if (*pcVar5 == '\0') {
                        if (cVar1 != '*') {
                            return -1;
                        }
                        goto LAB_star;
                    }
                    if (cVar1 == '*') goto LAB_star;
                    lVar2 = lVar2 + 1;
                } while ((cVar1 == *pcVar5) || (cVar1 == '?'));
            }
            return 1;
        }
        lVar6 = 0;
    }
LAB_star:
    /* skip consecutive '*' in the pattern */
    pcVar5 = param_2 + lVar6 + 1;
    do {
        pcVar3 = pcVar5;
        pcVar5 = pcVar3 + 1;
    } while (*pcVar3 == '*');
    uVar4 = 0;
    pcVar5 = param_1 + lVar6;
    if (*pcVar3 != '\0') {
        /* try to match the post-'*' pattern at each suffix of str */
        do {
            if (*pcVar5 == '\0') {
                return -1;
            }
            uVar4 = ap_strcmp_match(pcVar5, pcVar3);
            pcVar5 = pcVar5 + 1;
        } while (uVar4 == 1);
    }
    return uVar4;
}

#ifdef RECON_HARNESS
/* Minimal harness: present only to exercise/link the slice; not part of the
 * reconstructed function. Build with -DRECON_HARNESS. */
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

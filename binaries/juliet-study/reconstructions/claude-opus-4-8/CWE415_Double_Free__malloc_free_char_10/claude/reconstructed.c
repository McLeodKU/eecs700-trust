/*
 * Claude reconstruction of CWE415_Double_Free__malloc_free_char_10
 *
 * Reconstructed from the binary + Ghidra 7.0.0 decompilation.
 * x86-64 ELF (PIE), gcc.  Bad-only build (no good* functions compiled;
 * main() calls only bad()).
 *
 * The vulnerability (CWE-415 double free) is intentionally PRESERVED.
 *
 * Addresses map to Ghidra FUN_* names as documented in reconstruction_notes.md.
 */

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/*
 * Global flag read in bad().  In the binary it is DAT_00104078, a non-zero
 * initialized global (Juliet "globalReturnsTrue"-style constant).  Both guards
 * in bad() test this same global, so both branches execute -> double free.
 * Reconstructed as a global int that is non-zero (==1) to match observed
 * control flow (both branches taken).
 */
int globalTrue  = 1;   /* DAT_00104078 */
int globalFalse = 0;   /* companion constant implied by the _10 variant */

/* ---- forward declarations (io.c-style helpers) ---- */
void printLine(const char *line);                         /* FUN_001012a6 */

/* =========================================================================
 * bad()  -- FUN_001011f9
 * CWE-415: buffer malloc'd and freed under the first globalTrue guard, then
 * freed a SECOND time under the second globalTrue guard.
 * ========================================================================= */
void bad(void)
{
    char *data;

    data = NULL;

    if (globalTrue)
    {
        data = (char *)malloc(100 * sizeof(char));
        if (data == NULL)
        {
            exit(-1);
        }
        free(data);          /* first free */
    }

    if (globalTrue)
    {
        free(data);          /* VULNERABILITY: second free of same pointer */
    }
}

/* =========================================================================
 * main()  -- FUN_00101257
 * Seeds rand(), then calls bad() bracketed by printLine() diagnostics.
 * (Good paths omitted in this build.)
 * ========================================================================= */
int main(void)
{
    srand((unsigned int)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

/* =========================================================================
 * io.c-style helper functions (testcasesupport)
 * ========================================================================= */

/* FUN_001012a6 */
void printLine(const char *line)
{
    if (line != NULL)
    {
        puts(line);
    }
}

/* FUN_001012c8 */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
    {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_001012f9 */
void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_00101320 */
void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_0010134b */
void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_00101382 */
void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013ac  (identical %ld formatting in binary) */
void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_001013d6 */
void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_00101400 */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_0010142a : builds a 2-wchar NUL-terminated buffer then prints %ls */
void printWcharLine(wchar_t wcharHex)
{
    wchar_t tmp[2];
    tmp[0] = wcharHex;
    tmp[1] = 0;
    printf("%ls\n", tmp);
}

/* FUN_00101460 */
void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_00101487 */
void printHexUnsignedCharLine(unsigned char unsignedCharHex)
{
    printf("%02x\n", unsignedCharHex);
}

/* FUN_001014b1 */
void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_001014de */
void printIntIntLine(int intNumber1, int intNumber2)
{
    printf("%d -- %d\n", intNumber1, intNumber2);
}

/* FUN_00101510 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++)
    {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/*
 * FUN_00101572 : decodeHexChars
 * Reads pairs of hex-digit chars from 'src' into 'dst' (one byte per pair),
 * stopping at numChars or the first non-hex-digit.  Returns count decoded.
 */
size_t decodeHexChars(char *dst, size_t numChars, const char *src)
{
    size_t i = 0;
    while (i < numChars)
    {
        if (!isxdigit((unsigned char)src[i * 2]))
            break;
        if (!isxdigit((unsigned char)src[i * 2 + 1]))
            return i;
        sscanf(&src[i * 2], "%2hhx", (unsigned char *)&dst[i]);
        i++;
    }
    return i;
}

/*
 * FUN_00101652 : decodeHexWChars (wide-char variant)
 */
size_t decodeHexWChars(char *dst, size_t numChars, const wchar_t *src)
{
    size_t i = 0;
    while (i < numChars)
    {
        if (!iswxdigit(src[i]))       /* binary indexes src by wchar pairs */
            break;
        if (!iswxdigit(src[i + 1]))
            return i;
        swscanf(&src[i * 2], L"%2hhx", (unsigned char *)&dst[i]);
        i++;
    }
    return i;
}

/* FUN_0010170d : globalReturnsTrue */
int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_00101718 : globalReturnsFalse */
int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_00101723 : globalReturnsTrueOrFalse */
int globalReturnsTrueOrFalse(void)
{
    return (rand() % 2);
}

/*
 * FUN_00101741 .. FUN_001017b8 : 18 empty stub functions (each 7 bytes,
 * body is a bare `return;`).  These are additional testcasesupport entry
 * points present in the build whose bodies are empty in this configuration.
 * Exact source identities are uncertain; reconstructed as empty stubs to
 * preserve the function inventory and observable (no-op) behavior.
 */
void stub_00101741(void) { }
void stub_00101748(void) { }
void stub_0010174f(void) { }
void stub_00101756(void) { }
void stub_0010175d(void) { }
void stub_00101764(void) { }
void stub_0010176b(void) { }
void stub_00101772(void) { }
void stub_00101779(void) { }
void stub_00101780(void) { }
void stub_00101787(void) { }
void stub_0010178e(void) { }
void stub_00101795(void) { }
void stub_0010179c(void) { }
void stub_001017a3(void) { }
void stub_001017aa(void) { }
void stub_001017b1(void) { }
void stub_001017b8(void) { }

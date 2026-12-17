/*
 * Independent C reconstruction of binary:
 *   CWE415_Double_Free__malloc_free_char_34
 *
 * Based on the binary and Ghidra decompilation. This is a Juliet-style
 * CWE-415 (Double Free) test case, compiled as a "bad-only" build:
 * main() calls only the vulnerable bad() routine; no good() variant is
 * present in the binary.
 *
 * Function names below (bad, printLine, decodeHexChars, ...) are INFERRED
 * from behavior/signatures and the Juliet std_testcase support library.
 * The binary is stripped; original names are not present. Addresses from
 * the Ghidra analysis are given in comments for traceability.
 *
 * The double-free vulnerability is preserved intentionally (do not fix).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ------------------------------------------------------------------ */
/* Vulnerable routine  (FUN_001011f9)                                 */
/* ------------------------------------------------------------------ */
/*
 * Allocates a 100-byte buffer, then frees it twice -> CWE-415 double free.
 * The intervening pointer-handling that the "_34" (void* data flow)
 * variant performs is not observable in the optimized binary; the net
 * effect that survives in the image is malloc(100) followed by two free()
 * calls on the same pointer.
 */
void bad(void)
{
    void *ptr;

    ptr = malloc(100);          /* sizeof(char) * 100 */
    if (ptr == NULL) {
        exit(-1);
    }

    free(ptr);                  /* first free */
    free(ptr);                  /* second free -- DOUBLE FREE (CWE-415) */
}

/* ------------------------------------------------------------------ */
/* Juliet std_testcase support functions                              */
/* ------------------------------------------------------------------ */

/* FUN_001012a2 : printLine */
void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_001012c4 : printWLine */
void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_001012f5 : printIntLine */
void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_0010131c : printShortLine */
void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_00101347 : printFloatLine */
void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_0010137e : printLongLine */
void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013a8 : printLongLongLine (prints with %ld in this build) */
void printLongLongLine(long longLongNumber)
{
    printf("%ld\n", longLongNumber);
}

/* FUN_001013d2 : printSizeTLine */
void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_001013fc : printHexCharLine */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_00101426 : printWcharLine
 * Builds a 2-wchar (value + L'\0') buffer on the stack and prints it. */
void printWcharLine(wchar_t wideChar)
{
    wchar_t buf[2];
    buf[1] = 0;
    buf[0] = wideChar;
    printf("%ls\n", buf);
}

/* FUN_0010145c : printUnsignedLine */
void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_00101483 : printHexUnsignedCharLine */
void printHexUnsignedCharLine(unsigned char unsignedCharHex)
{
    printf("%02x\n", unsignedCharHex);
}

/* FUN_001014ad : printDoubleLine */
void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_001014da : printStructLine */
void printStructLine(const int *structLine)
{
    printf("%d -- %d\n", structLine[0], structLine[1]);
}

/* FUN_0010150c : printBytesLine */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_0010156e : decodeHexChars
 * Parses pairs of hex characters from 'src' into bytes stored in 'dest',
 * stopping at the first non-hex character or when 'numChars' is reached.
 * Note: 0x1000 is the glibc _ISxdigit ctype bit (__ctype_b_loc table). */
size_t decodeHexChars(char *dest, size_t numChars, const char *src)
{
    size_t i = 0;
    while (i < numChars) {
        if ((((*__ctype_b_loc())[(unsigned char)src[i * 2]]) & 0x1000) == 0) {
            break;
        }
        if ((((*__ctype_b_loc())[(unsigned char)src[i * 2 + 1]]) & 0x1000) == 0) {
            return i;
        }
        sscanf(&src[i * 2], "%2x", (unsigned int *)&dest[i]);
        /* decompiler stores a single parsed byte into dest[i] */
        i++;
    }
    return i;
}

/* FUN_0010164e : decodeHexWChars (wide-char variant) */
size_t decodeHexWChars(char *dest, size_t numChars, const wchar_t *src)
{
    size_t i = 0;
    while (i < numChars) {
        if (!iswxdigit(src[i * 2])) {
            break;
        }
        if (!iswxdigit(src[i * 2 + 1])) {
            return i;
        }
        swscanf(&src[i * 2], L"%2x", (unsigned int *)&dest[i]);
        i++;
    }
    return i;
}

/* FUN_00101709 : globalReturnsTrue */
int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_00101714 : globalReturnsFalse */
int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_0010171f : globalReturnsTrueOrFalse */
int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/* ------------------------------------------------------------------ */
/* Program entry  (FUN_00101253, launched via __libc_start_main)      */
/* ------------------------------------------------------------------ */
int main(void)
{
    srand((unsigned int)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

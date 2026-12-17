/*
 * Claude independent C reconstruction
 * Test case: CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08
 * Source binary: ELF 64-bit PIE, x86-64, stripped, gcc.
 *
 * This is a "bad-only" Juliet-style build: only the bad() path and its support
 * functions are present. The classic Juliet good()/goodG2B()/goodB2G()
 * functions are NOT in the binary (see reconstruction_notes.md).
 *
 * Reconstructed names are inferred from behavior; Ghidra FUN_ addresses are
 * noted in comments. The vulnerability (heap buffer overflow from an incorrect
 * buffer-size calculation, CWE-122 / CWE-131) is preserved exactly and is NOT
 * fixed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- flow-control helpers (constant / random decisions) ---- */
static int staticReturnsTrue(void)  { return 1; }   /* FUN_00101209 */
static int staticReturnsFalse(void) { return 0; }   /* FUN_00101214 */
int globalReturnsTrue(void)         { return 1; }   /* FUN_00101757 */
int globalReturnsFalse(void)        { return 0; }   /* FUN_00101762 */
int globalReturnsTrueOrFalse(void)  { return rand() % 2; } /* FUN_0010176d */

/* ---- I/O helpers (Juliet io.c), inferred from format strings ---- */
void printLine(const char *line)        /* FUN_001012f0 */
{
    if (line != NULL) {
        puts(line);
    }
}

void printWLine(const wchar_t *line)    /* FUN_00101312 */
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

void printIntLine(int intNumber)        /* FUN_00101343 */
{
    printf("%d\n", intNumber);
}

void printShortLine(short shortNumber)  /* FUN_0010136a */
{
    printf("%hd\n", shortNumber);
}

void printFloatLine(float floatNumber)  /* FUN_00101395 */
{
    printf("%f\n", (double)floatNumber);
}

void printLongLine(long longNumber)     /* FUN_001013cc */
{
    printf("%ld\n", longNumber);
}

void printLongLongLine(long longLongIntNumber) /* FUN_001013f6 (same "%ld") */
{
    printf("%ld\n", longLongIntNumber);
}

void printSizeTLine(size_t sizeTNumber) /* FUN_00101420 */
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)     /* FUN_0010144a */
{
    printf("%02x\n", charHex);
}

void printWcharLine(wchar_t wideChar)   /* FUN_00101474 */
{
    /* Builds a 2-element wchar buffer {wideChar, 0} and prints it as %ls */
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = 0;
    printf("%ls\n", (char *)s); /* decompiler showed printf("%ls", &local_10) */
}

void printUnsignedLine(unsigned unsignedNumber) /* FUN_001014aa */
{
    printf("%u\n", unsignedNumber);
}

void printHexByteLine(unsigned char byteHex)    /* FUN_001014d1 */
{
    printf("%02x\n", byteHex);
}

void printDoubleLine(double doubleNumber)       /* FUN_001014fb */
{
    printf("%g\n", doubleNumber);
}

void printStructLine(const unsigned *intPair)   /* FUN_00101528 */
{
    printf("%d -- %d\n", intPair[0], intPair[1]);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes) /* FUN_0010155a */
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* Decode a hex-char string into bytes; stops at first non-hex pair.
 * Returns number of bytes decoded.  FUN_001015bc */
size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           isxdigit((unsigned char)hex[numWritten * 2]) &&
           isxdigit((unsigned char)hex[numWritten * 2 + 1])) {
        int byte;
        sscanf(&hex[numWritten * 2], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* Wide-char variant.  FUN_0010169c */
size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           iswxdigit(hex[numWritten]) &&
           /* decompiler indexes the wide string in 8-byte (2 wchar) strides */
           iswxdigit(hex[numWritten])) {
        int byte;
        swscanf(&hex[numWritten * 2], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/*
 * Empty stub functions present in the binary (FUN_0010178b, _00101792,
 * _00101799, _001017a0, _001017a7, _001017ae, _001017b5, _001017bc,
 * _001017c3, _001017ca, _001017d1, _001017d8, _001017df, _001017e6,
 * _001017ed, _001017f4, _001017fb, _00101802).  Each is a bare `return;`
 * with no parameters and no observable behavior.  They are likely
 * body-less helper variants emitted by the build.  Represented here as a
 * single pattern; exact per-address bodies are in ghidra/decompiled.c.
 */
void stub_0010178b(void) { }
void stub_00101792(void) { }
void stub_00101799(void) { }
void stub_001017a0(void) { }
void stub_001017a7(void) { }
void stub_001017ae(void) { }
void stub_001017b5(void) { }
void stub_001017bc(void) { }
void stub_001017c3(void) { }
void stub_001017ca(void) { }
void stub_001017d1(void) { }
void stub_001017d8(void) { }
void stub_001017df(void) { }
void stub_001017e6(void) { }
void stub_001017ed(void) { }
void stub_001017f4(void) { }
void stub_001017fb(void) { }
void stub_00101802(void) { }

/*
 * The vulnerable function (bad).  FUN_0010121f
 *
 * Allocates only 10 BYTES but then memmove()s 10*sizeof(int) = 40 bytes into
 * it.  This is CWE-131 (incorrect calculation of buffer size) leading to a
 * CWE-122 heap-based buffer overflow.  Preserved as-is.
 */
void CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08_bad(void)
{
    int *data;
    data = NULL;
    if (staticReturnsTrue()) {
        /* BUG: 10 bytes allocated instead of 10*sizeof(int) */
        data = (int *)malloc(10);
        if (data == NULL) {
            exit(-1);
        }
    }
    {
        int source[10] = {0}; /* 40 bytes of zero on the stack */
        /* Overflows the 10-byte heap allocation by 30 bytes */
        memmove(data, source, 10 * sizeof(int));
        printIntLine(data[0]);
        free(data);
    }
}

/* main -> FUN_001012a1 (passed to __libc_start_main by the ELF entry stub) */
int main(void)
{
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08_bad();
    printLine("Finished bad()");

    return 0;
}

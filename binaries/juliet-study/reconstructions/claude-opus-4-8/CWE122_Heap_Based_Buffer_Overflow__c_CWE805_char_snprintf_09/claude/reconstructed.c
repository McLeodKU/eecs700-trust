/*
 * Independent C reconstruction of:
 *   CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09
 *
 * Reconstructed from a stripped x86-64 PIE ELF binary (GCC 14.2.0, Debian)
 * using Ghidra decompiler output. Function names are inferred from observed
 * behavior (printf format strings, call structure) and the well-known Juliet
 * io.c helper set. The binary is a "bad-only" build: good() variants and
 * several io.c helpers are present only as empty stubs.
 *
 * WARNING: This program intentionally contains a heap-based buffer overflow
 * (CWE-122 / CWE-805). The flaw is preserved as observed in the binary and
 * is NOT fixed here.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <time.h>

/* ---- io.c-style output helpers (observed) ---- */

void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* Compiled identically to printLongLine ("%ld") on this LP64 target. */
void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

void printSize_tLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* signed char hex variant */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

void printWcharLine(wchar_t wcharHex)
{
    wchar_t wcharString[2];
    wcharString[0] = wcharHex;
    wcharString[1] = 0;
    printf("%ls\n", wcharString);
}

void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* unsigned byte hex variant */
void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* prints two consecutive ints from a {int,int} structure */
struct _twoIntsStruct { int intOne; int intTwo; };
void printStructLine(const struct _twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* decode narrow hex-char pairs into bytes; stops at first non-hexdigit pair */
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

/* wide-char variant of decodeHexChars */
size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           iswxdigit(hex[numWritten * 2]) &&
           iswxdigit(hex[numWritten * 2 + 1])) {
        int byte;
        swscanf(&hex[numWritten * 2], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* ---- const-condition helpers (Juliet globals) ---- */

int globalReturnsTrue(void)        { return 1; }
int globalReturnsFalse(void)       { return 0; }
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* ---- vulnerable test case ---- */

void CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09_bad(void)
{
    char *data;
    data = NULL;
    /* Allocate a 50-byte heap buffer. */
    data = (char *)malloc(50 * sizeof(char));
    if (data == NULL) {
        exit(-1);
    }
    data[0] = '\0';
    {
        char source[100];
        memset(source, 'C', 100 - 1); /* fill with 'C' */
        source[100 - 1] = '\0';       /* null terminate */
        /* FLAW (CWE-122 / CWE-805): the length argument (100) exceeds the
         * 50-byte allocation of `data`, so snprintf can write past the end
         * of the heap buffer. */
        snprintf(data, 100, "%s", source);
        printLine(data);
        free(data);
    }
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    /* seed randomness used by the (stubbed) good/random paths */
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09_bad();
    printLine("Finished bad()");

    return 0;
}

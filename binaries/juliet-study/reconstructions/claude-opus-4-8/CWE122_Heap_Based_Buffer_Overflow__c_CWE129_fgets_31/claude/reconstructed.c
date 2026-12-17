/*
 * Independent C reconstruction of:
 *   CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
 *
 * Derived from the binary and Ghidra decompilation only. The binary is
 * stripped (all user functions appear as FUN_<addr>); the names below are
 * inferred from the well-known Juliet support-library shapes and from the
 * observable behavior of each function. See reconstruction_notes.md.
 *
 * This is a "bad only" build: main() (FUN_0010133d) calls only bad()
 * (FUN_00101219); no goodXXX variants are present in the binary.
 *
 * VULNERABILITY (preserved, NOT fixed):
 *   bad() reads an integer from stdin, allocates a 10-int heap buffer, and
 *   writes buffer[data] = 1 after validating only that data >= 0. There is
 *   no upper-bound check, so a value >= 10 (CWE-129 improper array index
 *   validation) causes a heap-based buffer overflow (CWE-122).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>

/* ---- inferred name map (binary FUN_ -> reconstructed) -------------------
 * FUN_00101219 bad
 * FUN_0010133d main
 * FUN_0010138c printLine
 * FUN_001013ae printWLine
 * FUN_001013df printIntLine
 * FUN_00101406 printShortLine
 * FUN_00101431 printFloatLine
 * FUN_00101468 printLongLine
 * FUN_00101492 printLongLongLine
 * FUN_001014bc printSizeTLine
 * FUN_001014e6 printHexCharLine
 * FUN_00101510 printWcharLine
 * FUN_00101546 printUnsignedLine
 * FUN_0010156d printHexUnsignedCharLine
 * FUN_00101597 printDoubleLine
 * FUN_001015c4 printStructLine
 * FUN_001015f6 printBytesLine
 * FUN_00101658 decodeHexChars
 * FUN_00101738 decodeHexWChars
 * FUN_001017f3 globalReturnsTrue
 * FUN_001017fe globalReturnsFalse
 * FUN_00101809 globalReturnsTrueOrFalse
 * ------------------------------------------------------------------------ */

/* ---- Juliet-style support library (io.c) -------------------------------- */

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

void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

void printWcharLine(wchar_t wideChar)
{
    /* local 2-wchar buffer: {wideChar, 0} printed with "%ls" */
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = 0;
    printf("%ls\n", (char *)s); /* matches decompiler's printf("%ls", &local) */
}

void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

void printHexUnsignedCharLine(unsigned char unsignedCharacter)
{
    printf("%02x\n", unsignedCharacter);
}

void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

void printStructLine(const int *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct[0], structTwoIntsStruct[1]);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes
           && isxdigit((unsigned char)hex[2 * numWritten])
           && isxdigit((unsigned char)hex[2 * numWritten + 1])) {
        int byte;
        sscanf(&hex[2 * numWritten], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        ++numWritten;
    }
    return numWritten;
}

size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes
           && iswxdigit(hex[2 * numWritten])
           && iswxdigit(hex[2 * numWritten + 1])) {
        int byte;
        swscanf(&hex[2 * numWritten], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        ++numWritten;
    }
    return numWritten;
}

int globalReturnsTrue(void)       { return 1; }
int globalReturnsFalse(void)      { return 0; }
int globalReturnsTrueOrFalse(void){ return rand() % 2; }

/* ---- vulnerable test case ----------------------------------------------- */

void bad(void)
{
    int data;
    int *dataArray;
    int i;

    data = -1;

    {
        char inputBuffer[14] = "";          /* local_2e[14] */
        if (fgets(inputBuffer, 14, stdin) != NULL) {
            data = atoi(inputBuffer);
        } else {
            printLine("fgets() failed.");
        }
    }

    dataArray = (int *)malloc(10 * sizeof(int)); /* malloc(0x28) */
    if (dataArray == NULL) {
        exit(-1);
    }

    for (i = 0; i < 10; ++i) {
        dataArray[i] = 0;
    }

    /* CWE-129: only the lower bound is validated; no upper-bound check.
     * data >= 10 overflows the 10-int heap allocation (CWE-122). */
    if (data < 0) {
        printLine("ERROR: Array index is negative.");
    } else {
        dataArray[data] = 1;               /* potential heap overflow */
        for (i = 0; i < 10; ++i) {
            printIntLine(dataArray[i]);
        }
    }

    free(dataArray);
}

/* ---- entry point -------------------------------------------------------- */

int main(void)
{
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

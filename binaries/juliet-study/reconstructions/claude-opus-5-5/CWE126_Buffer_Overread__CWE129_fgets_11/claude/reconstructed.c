/*
 * Claude reconstruction of CWE126_Buffer_Overread__CWE129_fgets_11
 * Independent C reconstruction from Ghidra analysis of the stripped binary.
 * Function names are descriptive names inferred from observed behaviour; original
 * Ghidra names/addresses are given in comments.  Unsafe behaviour is preserved.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <time.h>
#include <alloca.h>

/* ===== Support helpers (identical block observed in every binary) ===== */

/* FUN_001012eb @ 0x001012eb: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_0010130d @ 0x0010130d: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010133e @ 0x0010133e */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101365 @ 0x00101365 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101390 @ 0x00101390 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013c7 @ 0x001013c7 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013f1 @ 0x001013f1: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_0010141b @ 0x0010141b */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101445 @ 0x00101445: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010146f @ 0x0010146f: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014a5 @ 0x001014a5 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014cc @ 0x001014cc */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014f6 @ 0x001014f6 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101523 @ 0x00101523: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101555 @ 0x00101555 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015b7 @ 0x001015b7: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
size_t decodeHexChars(unsigned char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes && isxdigit(hex[2 * numWritten]) && isxdigit(hex[2 * numWritten + 1])) {
        int byte;
        sscanf(&hex[2 * numWritten], "%02x", &byte);
        bytes[numWritten] = (unsigned char)byte;
        ++numWritten;
    }
    return numWritten;
}

/* FUN_00101697 @ 0x00101697: wide variant */
size_t decodeHexWChars(unsigned char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes && iswxdigit(hex[2 * numWritten]) && iswxdigit(hex[2 * numWritten + 1])) {
        int byte;
        swscanf(&hex[2 * numWritten], L"%02x", &byte);
        bytes[numWritten] = (unsigned char)byte;
        ++numWritten;
    }
    return numWritten;
}

/* FUN_00101752 @ 0x00101752 */
int globalReturnsTrue(void) { return 1; }

/* FUN_0010175d @ 0x0010175d */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101768 @ 0x00101768 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101786 .. FUN_001017fd: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101786 */
void emptyStub02(void) {}   /* FUN_0010178d */
void emptyStub03(void) {}   /* FUN_00101794 */
void emptyStub04(void) {}   /* FUN_0010179b */
void emptyStub05(void) {}   /* FUN_001017a2 */
void emptyStub06(void) {}   /* FUN_001017a9 */
void emptyStub07(void) {}   /* FUN_001017b0 */
void emptyStub08(void) {}   /* FUN_001017b7 */
void emptyStub09(void) {}   /* FUN_001017be */
void emptyStub10(void) {}   /* FUN_001017c5 */
void emptyStub11(void) {}   /* FUN_001017cc */
void emptyStub12(void) {}   /* FUN_001017d3 */
void emptyStub13(void) {}   /* FUN_001017da */
void emptyStub14(void) {}   /* FUN_001017e1 */
void emptyStub15(void) {}   /* FUN_001017e8 */
void emptyStub16(void) {}   /* FUN_001017ef */
void emptyStub17(void) {}   /* FUN_001017f6 */
void emptyStub18(void) {}   /* FUN_001017fd */

/* ===== Test logic ===== */

/* FUN_001011e9 @ 0x001011e9: index from stdin; reads buffer[data] from a 10-int stack array
   with only a negative check -> stack buffer over-read. Both blocks are guarded by the support
   predicate FUN_00101752 (globalReturnsTrue). */
void bad(void)
{
    int data = -1;
    if (globalReturnsTrue()) {
        char inputBuffer[14] = "";
        if (fgets(inputBuffer, 14, stdin) != NULL)
            data = atoi(inputBuffer);
        else
            printLine("fgets() failed.");
    }
    if (globalReturnsTrue()) {
        int buffer[10] = { 0 };
        if (data >= 0)
            printIntLine(buffer[data]);        /* no upper-bound check: over-read */
        else
            printLine("ERROR: Array index is negative");
    }
}

/* FUN_0010129c @ 0x0010129c: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

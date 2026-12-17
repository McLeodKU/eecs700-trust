/*
 * Claude reconstruction of CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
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

/* FUN_00101310 @ 0x00101310: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101332 @ 0x00101332: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101363 @ 0x00101363 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010138a @ 0x0010138a */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013b5 @ 0x001013b5 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013ec @ 0x001013ec */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101416 @ 0x00101416: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101440 @ 0x00101440 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010146a @ 0x0010146a: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101494 @ 0x00101494: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014ca @ 0x001014ca */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014f1 @ 0x001014f1 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_0010151b @ 0x0010151b */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101548 @ 0x00101548: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010157a @ 0x0010157a */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015dc @ 0x001015dc: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016bc @ 0x001016bc: wide variant */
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

/* FUN_00101777 @ 0x00101777 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101782 @ 0x00101782 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010178d @ 0x0010178d */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_001017ab .. FUN_00101822: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_001017ab */
void emptyStub02(void) {}   /* FUN_001017b2 */
void emptyStub03(void) {}   /* FUN_001017b9 */
void emptyStub04(void) {}   /* FUN_001017c0 */
void emptyStub05(void) {}   /* FUN_001017c7 */
void emptyStub06(void) {}   /* FUN_001017ce */
void emptyStub07(void) {}   /* FUN_001017d5 */
void emptyStub08(void) {}   /* FUN_001017dc */
void emptyStub09(void) {}   /* FUN_001017e3 */
void emptyStub10(void) {}   /* FUN_001017ea */
void emptyStub11(void) {}   /* FUN_001017f1 */
void emptyStub12(void) {}   /* FUN_001017f8 */
void emptyStub13(void) {}   /* FUN_001017ff */
void emptyStub14(void) {}   /* FUN_00101806 */
void emptyStub15(void) {}   /* FUN_0010180d */
void emptyStub16(void) {}   /* FUN_00101814 */
void emptyStub17(void) {}   /* FUN_0010181b */
void emptyStub18(void) {}   /* FUN_00101822 */

/* ===== Test logic ===== */

/* Read-only global at .rodata 0x00102090 = 5, compared with 5 at 0x00101250
   (Ghidra drops the branch). */
const int GLOBAL_CONST_FIVE = 5;

/* FUN_001011e9 @ 0x001011e9: wchar_t buffer of 100 from alloca(400); data is set to 8 wide
   characters *before* the buffer, then 400 bytes are memcpy'd there -> stack underwrite. */
void bad(void)
{
    wchar_t *data;                                   /* uninitialised if guard were false */
    wchar_t *dataBuffer = (wchar_t *)alloca(100 * sizeof(wchar_t));
    wmemset(dataBuffer, L'A', 100 - 1);
    dataBuffer[100 - 1] = L'\0';
    if (GLOBAL_CONST_FIVE == 5) {
        data = dataBuffer - 8;                       /* points before the allocation */
    }
    {
        wchar_t source[100];
        wmemset(source, L'C', 100 - 1);
        source[100 - 1] = L'\0';
        memcpy(data, source, 100 * sizeof(wchar_t)); /* writes 32 bytes below the buffer */
        data[100 - 1] = L'\0';
        printWLine(data);
    }
}

/* FUN_001012c1 @ 0x001012c1: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

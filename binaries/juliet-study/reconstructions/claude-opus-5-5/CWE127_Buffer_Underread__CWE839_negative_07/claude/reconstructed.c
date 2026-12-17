/*
 * Claude reconstruction of CWE127_Buffer_Underread__CWE839_negative_07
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

/* FUN_0010127f @ 0x0010127f: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012a1 @ 0x001012a1: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_001012d2 @ 0x001012d2 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_001012f9 @ 0x001012f9 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101324 @ 0x00101324 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_0010135b @ 0x0010135b */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101385 @ 0x00101385: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_001013af @ 0x001013af */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_001013d9 @ 0x001013d9: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101403 @ 0x00101403: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101439 @ 0x00101439 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_00101460 @ 0x00101460 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_0010148a @ 0x0010148a */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_001014b7 @ 0x001014b7: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_001014e9 @ 0x001014e9 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_0010154b @ 0x0010154b: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_0010162b @ 0x0010162b: wide variant */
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

/* FUN_001016e6 @ 0x001016e6 */
int globalReturnsTrue(void) { return 1; }

/* FUN_001016f1 @ 0x001016f1 */
int globalReturnsFalse(void) { return 0; }

/* FUN_001016fc @ 0x001016fc */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010171a .. FUN_00101791: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010171a */
void emptyStub02(void) {}   /* FUN_00101721 */
void emptyStub03(void) {}   /* FUN_00101728 */
void emptyStub04(void) {}   /* FUN_0010172f */
void emptyStub05(void) {}   /* FUN_00101736 */
void emptyStub06(void) {}   /* FUN_0010173d */
void emptyStub07(void) {}   /* FUN_00101744 */
void emptyStub08(void) {}   /* FUN_0010174b */
void emptyStub09(void) {}   /* FUN_00101752 */
void emptyStub10(void) {}   /* FUN_00101759 */
void emptyStub11(void) {}   /* FUN_00101760 */
void emptyStub12(void) {}   /* FUN_00101767 */
void emptyStub13(void) {}   /* FUN_0010176e */
void emptyStub14(void) {}   /* FUN_00101775 */
void emptyStub15(void) {}   /* FUN_0010177c */
void emptyStub16(void) {}   /* FUN_00101783 */
void emptyStub17(void) {}   /* FUN_0010178a */
void emptyStub18(void) {}   /* FUN_00101791 */

/* ===== Test logic ===== */

/* Writable global int at .data 0x00104060, initial value 5 (Ghidra DAT_00104060). */
static int staticFive = 5;

/* FUN_001011c9 @ 0x001011c9: index set to -5; reads buffer[-5] from a 10-int stack array with
   only an upper-bound check -> stack buffer under-read. */
void bad(void)
{
    int data = -1;
    if (staticFive == 5) {
        data = -5;
    }
    if (staticFive == 5) {
        int buffer[10] = { 0 };
        if (data < 10)                          /* cmpl $9; jg */
            printIntLine(buffer[data]);         /* buffer[-5]: read before array start */
        else
            printLine("ERROR: Array index is too big.");
    }
}

/* FUN_00101230 @ 0x00101230: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

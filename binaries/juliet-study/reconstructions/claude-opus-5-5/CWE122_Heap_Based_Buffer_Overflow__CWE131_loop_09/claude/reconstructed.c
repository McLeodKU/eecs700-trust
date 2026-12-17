/*
 * Claude reconstruction of CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09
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

/* FUN_001012e1 @ 0x001012e1: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101303 @ 0x00101303: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101334 @ 0x00101334 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010135b @ 0x0010135b */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101386 @ 0x00101386 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013bd @ 0x001013bd */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013e7 @ 0x001013e7: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101411 @ 0x00101411 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010143b @ 0x0010143b: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101465 @ 0x00101465: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_0010149b @ 0x0010149b */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014c2 @ 0x001014c2 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014ec @ 0x001014ec */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101519 @ 0x00101519: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010154b @ 0x0010154b */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015ad @ 0x001015ad: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_0010168d @ 0x0010168d: wide variant */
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

/* FUN_00101748 @ 0x00101748 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101753 @ 0x00101753 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010175e @ 0x0010175e */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010177c .. FUN_001017f3: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010177c */
void emptyStub02(void) {}   /* FUN_00101783 */
void emptyStub03(void) {}   /* FUN_0010178a */
void emptyStub04(void) {}   /* FUN_00101791 */
void emptyStub05(void) {}   /* FUN_00101798 */
void emptyStub06(void) {}   /* FUN_0010179f */
void emptyStub07(void) {}   /* FUN_001017a6 */
void emptyStub08(void) {}   /* FUN_001017ad */
void emptyStub09(void) {}   /* FUN_001017b4 */
void emptyStub10(void) {}   /* FUN_001017bb */
void emptyStub11(void) {}   /* FUN_001017c2 */
void emptyStub12(void) {}   /* FUN_001017c9 */
void emptyStub13(void) {}   /* FUN_001017d0 */
void emptyStub14(void) {}   /* FUN_001017d7 */
void emptyStub15(void) {}   /* FUN_001017de */
void emptyStub16(void) {}   /* FUN_001017e5 */
void emptyStub17(void) {}   /* FUN_001017ec */
void emptyStub18(void) {}   /* FUN_001017f3 */

/* ===== Test logic ===== */

/* Read-only global at .rodata 0x00102088 = 1, tested at 0x00101209 (Ghidra drops the branch). */
const int GLOBAL_CONST_TRUE = 1;

/* FUN_001011f9 @ 0x001011f9: allocates 10 *bytes* for what is used as 10 ints (40 bytes),
   then copies 10 ints -> heap overflow (allocation size computed without sizeof(int)). */
void bad(void)
{
    int *data = NULL;
    if (GLOBAL_CONST_TRUE) {
        data = (int *)malloc(10);           /* 10 bytes, not 10 * sizeof(int) */
        if (data == NULL)
            exit(-1);
    }
    {
        int source[10] = { 0 };
        size_t i;
        for (i = 0; i < 10; i++)
            data[i] = source[i];            /* writes 40 bytes into 10 */
        printIntLine(data[0]);
        free(data);
    }
}

/* FUN_00101292 @ 0x00101292: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

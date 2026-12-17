/*
 * Claude reconstruction of CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08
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

/* FUN_001012f0 @ 0x001012f0: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101312 @ 0x00101312: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101343 @ 0x00101343 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010136a @ 0x0010136a */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101395 @ 0x00101395 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013cc @ 0x001013cc */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013f6 @ 0x001013f6: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101420 @ 0x00101420 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010144a @ 0x0010144a: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101474 @ 0x00101474: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014aa @ 0x001014aa */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014d1 @ 0x001014d1 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014fb @ 0x001014fb */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101528 @ 0x00101528: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010155a @ 0x0010155a */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015bc @ 0x001015bc: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_0010169c @ 0x0010169c: wide variant */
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

/* FUN_00101757 @ 0x00101757 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101762 @ 0x00101762 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010176d @ 0x0010176d */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010178b .. FUN_00101802: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010178b */
void emptyStub02(void) {}   /* FUN_00101792 */
void emptyStub03(void) {}   /* FUN_00101799 */
void emptyStub04(void) {}   /* FUN_001017a0 */
void emptyStub05(void) {}   /* FUN_001017a7 */
void emptyStub06(void) {}   /* FUN_001017ae */
void emptyStub07(void) {}   /* FUN_001017b5 */
void emptyStub08(void) {}   /* FUN_001017bc */
void emptyStub09(void) {}   /* FUN_001017c3 */
void emptyStub10(void) {}   /* FUN_001017ca */
void emptyStub11(void) {}   /* FUN_001017d1 */
void emptyStub12(void) {}   /* FUN_001017d8 */
void emptyStub13(void) {}   /* FUN_001017df */
void emptyStub14(void) {}   /* FUN_001017e6 */
void emptyStub15(void) {}   /* FUN_001017ed */
void emptyStub16(void) {}   /* FUN_001017f4 */
void emptyStub17(void) {}   /* FUN_001017fb */
void emptyStub18(void) {}   /* FUN_00101802 */

/* ===== Test logic ===== */

/* FUN_00101209 @ 0x00101209: returns 1 (called as the guard predicate). */
static int staticReturnsTrue(void) { return 1; }

/* FUN_00101214 @ 0x00101214: returns 0; no callers observed (only .eh_frame references). */
static int staticReturnsFalse(void) { return 0; }

/* FUN_0010121f @ 0x0010121f: malloc(10) bytes used as int[10]; memmove of 40 bytes
   -> heap overflow. */
void bad(void)
{
    int *data = NULL;
    if (staticReturnsTrue()) {
        data = (int *)malloc(10);           /* 10 bytes instead of 10 * sizeof(int) */
        if (data == NULL)
            exit(-1);
    }
    {
        int source[10] = { 0 };
        memmove(data, source, 10 * sizeof(int));   /* 40 bytes into 10 */
        printIntLine(data[0]);
        free(data);
    }
}

/* FUN_001012a1 @ 0x001012a1: main */
int main(void)
{
    (void)staticReturnsFalse;   /* referenced only to keep the unused function (it exists in the binary) */
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

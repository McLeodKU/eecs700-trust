/*
 * Claude reconstruction of CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06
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

/* FUN_00101309 @ 0x00101309: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_0010132b @ 0x0010132b: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010135c @ 0x0010135c */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101383 @ 0x00101383 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013ae @ 0x001013ae */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013e5 @ 0x001013e5 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_0010140f @ 0x0010140f: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101439 @ 0x00101439 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101463 @ 0x00101463: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010148d @ 0x0010148d: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014c3 @ 0x001014c3 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014ea @ 0x001014ea */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_00101514 @ 0x00101514 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101541 @ 0x00101541: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101573 @ 0x00101573 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015d5 @ 0x001015d5: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016b5 @ 0x001016b5: wide variant */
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

/* FUN_00101770 @ 0x00101770 */
int globalReturnsTrue(void) { return 1; }

/* FUN_0010177b @ 0x0010177b */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101786 @ 0x00101786 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_001017a4 .. FUN_0010181b: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_001017a4 */
void emptyStub02(void) {}   /* FUN_001017ab */
void emptyStub03(void) {}   /* FUN_001017b2 */
void emptyStub04(void) {}   /* FUN_001017b9 */
void emptyStub05(void) {}   /* FUN_001017c0 */
void emptyStub06(void) {}   /* FUN_001017c7 */
void emptyStub07(void) {}   /* FUN_001017ce */
void emptyStub08(void) {}   /* FUN_001017d5 */
void emptyStub09(void) {}   /* FUN_001017dc */
void emptyStub10(void) {}   /* FUN_001017e3 */
void emptyStub11(void) {}   /* FUN_001017ea */
void emptyStub12(void) {}   /* FUN_001017f1 */
void emptyStub13(void) {}   /* FUN_001017f8 */
void emptyStub14(void) {}   /* FUN_001017ff */
void emptyStub15(void) {}   /* FUN_00101806 */
void emptyStub16(void) {}   /* FUN_0010180d */
void emptyStub17(void) {}   /* FUN_00101814 */
void emptyStub18(void) {}   /* FUN_0010181b */

/* ===== Test logic ===== */

/* Guard at 0x00101250: "mov $5,%eax; cmp $5,%eax; jne" (compile-time constant 5).
   Ghidra folds it away; restored to preserve control flow. */
static const int STATIC_CONST_FIVE = 5;

/* FUN_001011e9 @ 0x001011e9: data points 8 wide chars before an alloca(400) buffer; 400 bytes
   are memcpy'd *from* there into a local array -> stack buffer under-read. */
void bad(void)
{
    wchar_t *data;                                   /* uninitialised if guard were false */
    wchar_t *dataBuffer = (wchar_t *)alloca(100 * sizeof(wchar_t));
    wmemset(dataBuffer, L'A', 100 - 1);
    dataBuffer[100 - 1] = L'\0';
    if (STATIC_CONST_FIVE == 5) {
        data = dataBuffer - 8;                       /* before the allocation */
    }
    {
        wchar_t dest[100];
        wmemset(dest, L'C', 100 - 1);
        dest[100 - 1] = L'\0';
        memcpy(dest, data, 100 * sizeof(wchar_t));   /* reads 32 bytes below the buffer */
        dest[100 - 1] = L'\0';
        printWLine(dest);
    }
}

/* FUN_001012ba @ 0x001012ba: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

/*
 * Claude reconstruction of CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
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

/* FUN_001012f5 @ 0x001012f5: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101317 @ 0x00101317: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101348 @ 0x00101348 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010136f @ 0x0010136f */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_0010139a @ 0x0010139a */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013d1 @ 0x001013d1 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013fb @ 0x001013fb: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101425 @ 0x00101425 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010144f @ 0x0010144f: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101479 @ 0x00101479: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014af @ 0x001014af */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014d6 @ 0x001014d6 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_00101500 @ 0x00101500 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010152d @ 0x0010152d: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010155f @ 0x0010155f */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015c1 @ 0x001015c1: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016a1 @ 0x001016a1: wide variant */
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

/* FUN_0010175c @ 0x0010175c */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101767 @ 0x00101767 */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101772 @ 0x00101772 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101790 .. FUN_00101807: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101790 */
void emptyStub02(void) {}   /* FUN_00101797 */
void emptyStub03(void) {}   /* FUN_0010179e */
void emptyStub04(void) {}   /* FUN_001017a5 */
void emptyStub05(void) {}   /* FUN_001017ac */
void emptyStub06(void) {}   /* FUN_001017b3 */
void emptyStub07(void) {}   /* FUN_001017ba */
void emptyStub08(void) {}   /* FUN_001017c1 */
void emptyStub09(void) {}   /* FUN_001017c8 */
void emptyStub10(void) {}   /* FUN_001017cf */
void emptyStub11(void) {}   /* FUN_001017d6 */
void emptyStub12(void) {}   /* FUN_001017dd */
void emptyStub13(void) {}   /* FUN_001017e4 */
void emptyStub14(void) {}   /* FUN_001017eb */
void emptyStub15(void) {}   /* FUN_001017f2 */
void emptyStub16(void) {}   /* FUN_001017f9 */
void emptyStub17(void) {}   /* FUN_00101800 */
void emptyStub18(void) {}   /* FUN_00101807 */

/* ===== Test logic ===== */

/* Writable file-scope int at .data 0x00104088, initial value 5 (Ghidra DAT_00104088). */
static int staticFive = 5;

/* FUN_00101219 @ 0x00101219: malloc(10) then memmove of strlen("AAAAAAAAAA")+1 = 11 bytes
   -> 1-byte heap overflow. */
void bad(void)
{
    char *data = NULL;
    if (staticFive == 5) {
        data = (char *)malloc(10 * sizeof(char));
        if (data == NULL)
            exit(-1);
    }
    {
        char source[10 + 1] = "AAAAAAAAAA";
        memmove(data, source, (strlen(source) + 1) * sizeof(char));   /* 11 bytes into 10 */
        printLine(data);
        free(data);
    }
}

/* FUN_001012a6 @ 0x001012a6: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

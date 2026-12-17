/*
 * Claude reconstruction of CWE415_Double_Free__malloc_free_char_34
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

/* FUN_001012a2 @ 0x001012a2: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012c4 @ 0x001012c4: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_001012f5 @ 0x001012f5 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010131c @ 0x0010131c */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101347 @ 0x00101347 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_0010137e @ 0x0010137e */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013a8 @ 0x001013a8: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_001013d2 @ 0x001013d2 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_001013fc @ 0x001013fc: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101426 @ 0x00101426: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_0010145c @ 0x0010145c */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_00101483 @ 0x00101483 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014ad @ 0x001014ad */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_001014da @ 0x001014da: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010150c @ 0x0010150c */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_0010156e @ 0x0010156e: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_0010164e @ 0x0010164e: wide variant */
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

/* FUN_00101709 @ 0x00101709 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101714 @ 0x00101714 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010171f @ 0x0010171f */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010173d .. FUN_001017b4: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010173d */
void emptyStub02(void) {}   /* FUN_00101744 */
void emptyStub03(void) {}   /* FUN_0010174b */
void emptyStub04(void) {}   /* FUN_00101752 */
void emptyStub05(void) {}   /* FUN_00101759 */
void emptyStub06(void) {}   /* FUN_00101760 */
void emptyStub07(void) {}   /* FUN_00101767 */
void emptyStub08(void) {}   /* FUN_0010176e */
void emptyStub09(void) {}   /* FUN_00101775 */
void emptyStub10(void) {}   /* FUN_0010177c */
void emptyStub11(void) {}   /* FUN_00101783 */
void emptyStub12(void) {}   /* FUN_0010178a */
void emptyStub13(void) {}   /* FUN_00101791 */
void emptyStub14(void) {}   /* FUN_00101798 */
void emptyStub15(void) {}   /* FUN_0010179f */
void emptyStub16(void) {}   /* FUN_001017a6 */
void emptyStub17(void) {}   /* FUN_001017ad */
void emptyStub18(void) {}   /* FUN_001017b4 */

/* ===== Test logic ===== */

/* 8-byte stack slot at rbp-0x18 is written as one pointer and read back as another: modelled
   as a union of two char pointers (aliasing inferred from the disassembly). */
typedef union {
    char *unionFirst;
    char *unionSecond;
} charPtrUnion;

/* FUN_001011f9 @ 0x001011f9: malloc(100), free, then the same pointer (passed through a union)
   is freed again -> double free. */
void bad(void)
{
    char *data;
    charPtrUnion myUnion;
    data = NULL;
    data = (char *)malloc(100 * sizeof(char));
    if (data == NULL)
        exit(-1);
    free(data);
    myUnion.unionFirst = data;
    {
        char *data2 = myUnion.unionSecond;
        free(data2);                     /* second free of the same pointer */
    }
}

/* FUN_00101253 @ 0x00101253: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

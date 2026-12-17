/*
 * Claude reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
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

/* FUN_0010131e @ 0x0010131e: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101340 @ 0x00101340: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101371 @ 0x00101371 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101398 @ 0x00101398 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013c3 @ 0x001013c3 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013fa @ 0x001013fa */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101424 @ 0x00101424: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_0010144e @ 0x0010144e */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101478 @ 0x00101478: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_001014a2 @ 0x001014a2: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014d8 @ 0x001014d8 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014ff @ 0x001014ff */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_00101529 @ 0x00101529 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101556 @ 0x00101556: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101588 @ 0x00101588 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015ea @ 0x001015ea: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016ca @ 0x001016ca: wide variant */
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

/* FUN_00101785 @ 0x00101785 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101790 @ 0x00101790 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010179b @ 0x0010179b */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_001017b9 .. FUN_00101830: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_001017b9 */
void emptyStub02(void) {}   /* FUN_001017c0 */
void emptyStub03(void) {}   /* FUN_001017c7 */
void emptyStub04(void) {}   /* FUN_001017ce */
void emptyStub05(void) {}   /* FUN_001017d5 */
void emptyStub06(void) {}   /* FUN_001017dc */
void emptyStub07(void) {}   /* FUN_001017e3 */
void emptyStub08(void) {}   /* FUN_001017ea */
void emptyStub09(void) {}   /* FUN_001017f1 */
void emptyStub10(void) {}   /* FUN_001017f8 */
void emptyStub11(void) {}   /* FUN_001017ff */
void emptyStub12(void) {}   /* FUN_00101806 */
void emptyStub13(void) {}   /* FUN_0010180d */
void emptyStub14(void) {}   /* FUN_00101814 */
void emptyStub15(void) {}   /* FUN_0010181b */
void emptyStub16(void) {}   /* FUN_00101822 */
void emptyStub17(void) {}   /* FUN_00101829 */
void emptyStub18(void) {}   /* FUN_00101830 */

/* ===== Test logic ===== */

/* Read-only global holding 5 (observed at .rodata 0x00102090, loaded from memory and
   compared with 5 at 0x00101249).  Ghidra treats it as constant and drops the branch. */
const int GLOBAL_CONST_FIVE = 5;

/* FUN_001011d9 @ 0x001011d9: two alloca() buffers (10 and 11 bytes); the 10-byte one is
   used as destination for an 11-byte copy (10 chars + NUL) -> 1-byte stack overflow. */
void bad(void)
{
    char *data;                                   /* uninitialised if the guard were false */
    char *dataBadBuffer  = (char *)alloca(10);
    char *dataGoodBuffer = (char *)alloca(10 + 1);
    (void)dataGoodBuffer;                         /* allocated but never used in the binary */
    if (GLOBAL_CONST_FIVE == 5) {
        data = dataBadBuffer;
        data[0] = '\0';
    }
    {
        char source[10 + 1] = "AAAAAAAAAA";
        size_t i, sourceLen;
        sourceLen = strlen(source);
        for (i = 0; i < sourceLen + 1; i++)       /* copies the NUL too: off-by-one write */
            data[i] = source[i];
        printLine(data);
    }
}

/* FUN_001012cf @ 0x001012cf: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

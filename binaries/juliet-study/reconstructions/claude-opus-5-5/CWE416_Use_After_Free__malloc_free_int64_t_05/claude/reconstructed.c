/*
 * Claude reconstruction of CWE416_Use_After_Free__malloc_free_int64_t_05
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

/* FUN_001012d9 @ 0x001012d9: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012fb @ 0x001012fb: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010132c @ 0x0010132c */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101353 @ 0x00101353 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_0010137e @ 0x0010137e */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013b5 @ 0x001013b5 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013df @ 0x001013df: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101409 @ 0x00101409 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101433 @ 0x00101433: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010145d @ 0x0010145d: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101493 @ 0x00101493 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014ba @ 0x001014ba */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014e4 @ 0x001014e4 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101511 @ 0x00101511: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101543 @ 0x00101543 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015a5 @ 0x001015a5: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101685 @ 0x00101685: wide variant */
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

/* FUN_00101740 @ 0x00101740 */
int globalReturnsTrue(void) { return 1; }

/* FUN_0010174b @ 0x0010174b */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101756 @ 0x00101756 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101774 .. FUN_001017eb: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101774 */
void emptyStub02(void) {}   /* FUN_0010177b */
void emptyStub03(void) {}   /* FUN_00101782 */
void emptyStub04(void) {}   /* FUN_00101789 */
void emptyStub05(void) {}   /* FUN_00101790 */
void emptyStub06(void) {}   /* FUN_00101797 */
void emptyStub07(void) {}   /* FUN_0010179e */
void emptyStub08(void) {}   /* FUN_001017a5 */
void emptyStub09(void) {}   /* FUN_001017ac */
void emptyStub10(void) {}   /* FUN_001017b3 */
void emptyStub11(void) {}   /* FUN_001017ba */
void emptyStub12(void) {}   /* FUN_001017c1 */
void emptyStub13(void) {}   /* FUN_001017c8 */
void emptyStub14(void) {}   /* FUN_001017cf */
void emptyStub15(void) {}   /* FUN_001017d6 */
void emptyStub16(void) {}   /* FUN_001017dd */
void emptyStub17(void) {}   /* FUN_001017e4 */
void emptyStub18(void) {}   /* FUN_001017eb */

/* ===== Test logic ===== */

/* Writable int at .data 0x00104078 = 1 (Ghidra DAT_00104078), tested with test/je. */
static int staticTrue = 1;

/* FUN_001011f9 @ 0x001011f9: 100 int64 values (800 bytes) set to 5, block freed, then
   data[0] is read and printed -> use after free. */
void bad(void)
{
    int64_t *data;
    data = NULL;
    if (staticTrue) {
        data = (int64_t *)malloc(100 * sizeof(int64_t));
        if (data == NULL)
            exit(-1);
        {
            size_t i;
            for (i = 0; i < 100; i++)
                data[i] = 5LL;
        }
        free(data);
    }
    if (staticTrue) {
        printLongLongLine(data[0]);      /* read of freed memory */
    }
}

/* FUN_0010128a @ 0x0010128a: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

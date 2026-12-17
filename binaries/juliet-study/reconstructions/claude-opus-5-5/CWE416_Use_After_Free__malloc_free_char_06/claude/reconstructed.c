/*
 * Claude reconstruction of CWE416_Use_After_Free__malloc_free_char_06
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

/* FUN_001012d7 @ 0x001012d7: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012f9 @ 0x001012f9: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010132a @ 0x0010132a */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101351 @ 0x00101351 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_0010137c @ 0x0010137c */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013b3 @ 0x001013b3 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013dd @ 0x001013dd: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101407 @ 0x00101407 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101431 @ 0x00101431: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010145b @ 0x0010145b: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101491 @ 0x00101491 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014b8 @ 0x001014b8 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014e2 @ 0x001014e2 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010150f @ 0x0010150f: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101541 @ 0x00101541 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015a3 @ 0x001015a3: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101683 @ 0x00101683: wide variant */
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

/* FUN_0010173e @ 0x0010173e */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101749 @ 0x00101749 */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101754 @ 0x00101754 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101772 .. FUN_001017e9: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101772 */
void emptyStub02(void) {}   /* FUN_00101779 */
void emptyStub03(void) {}   /* FUN_00101780 */
void emptyStub04(void) {}   /* FUN_00101787 */
void emptyStub05(void) {}   /* FUN_0010178e */
void emptyStub06(void) {}   /* FUN_00101795 */
void emptyStub07(void) {}   /* FUN_0010179c */
void emptyStub08(void) {}   /* FUN_001017a3 */
void emptyStub09(void) {}   /* FUN_001017aa */
void emptyStub10(void) {}   /* FUN_001017b1 */
void emptyStub11(void) {}   /* FUN_001017b8 */
void emptyStub12(void) {}   /* FUN_001017bf */
void emptyStub13(void) {}   /* FUN_001017c6 */
void emptyStub14(void) {}   /* FUN_001017cd */
void emptyStub15(void) {}   /* FUN_001017d4 */
void emptyStub16(void) {}   /* FUN_001017db */
void emptyStub17(void) {}   /* FUN_001017e2 */
void emptyStub18(void) {}   /* FUN_001017e9 */

/* ===== Test logic ===== */

/* Two guards "mov $5,%eax; cmp $5,%eax; jne" at 0x00101219 and 0x0010126f (compile-time
   constant). Ghidra folds them; restored to preserve control flow. */
static const int STATIC_CONST_FIVE = 5;

/* FUN_00101209 @ 0x00101209: 100-byte heap string is freed and then printed -> use after free. */
void bad(void)
{
    char *data;
    data = NULL;
    if (STATIC_CONST_FIVE == 5) {
        data = (char *)malloc(100 * sizeof(char));
        if (data == NULL)
            exit(-1);
        memset(data, 'A', 100 - 1);
        data[100 - 1] = '\0';
        free(data);
    }
    if (STATIC_CONST_FIVE == 5) {
        printLine(data);                 /* read of freed memory */
    }
}

/* FUN_00101288 @ 0x00101288: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

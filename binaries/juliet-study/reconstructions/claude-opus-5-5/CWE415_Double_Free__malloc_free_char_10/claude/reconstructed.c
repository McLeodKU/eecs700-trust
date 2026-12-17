/*
 * Claude reconstruction of CWE415_Double_Free__malloc_free_char_10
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

/* FUN_001012a6 @ 0x001012a6: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012c8 @ 0x001012c8: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_001012f9 @ 0x001012f9 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101320 @ 0x00101320 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_0010134b @ 0x0010134b */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_00101382 @ 0x00101382 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013ac @ 0x001013ac: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_001013d6 @ 0x001013d6 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101400 @ 0x00101400: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010142a @ 0x0010142a: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101460 @ 0x00101460 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_00101487 @ 0x00101487 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014b1 @ 0x001014b1 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_001014de @ 0x001014de: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101510 @ 0x00101510 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_00101572 @ 0x00101572: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101652 @ 0x00101652: wide variant */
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

/* FUN_0010170d @ 0x0010170d */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101718 @ 0x00101718 */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101723 @ 0x00101723 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101741 .. FUN_001017b8: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101741 */
void emptyStub02(void) {}   /* FUN_00101748 */
void emptyStub03(void) {}   /* FUN_0010174f */
void emptyStub04(void) {}   /* FUN_00101756 */
void emptyStub05(void) {}   /* FUN_0010175d */
void emptyStub06(void) {}   /* FUN_00101764 */
void emptyStub07(void) {}   /* FUN_0010176b */
void emptyStub08(void) {}   /* FUN_00101772 */
void emptyStub09(void) {}   /* FUN_00101779 */
void emptyStub10(void) {}   /* FUN_00101780 */
void emptyStub11(void) {}   /* FUN_00101787 */
void emptyStub12(void) {}   /* FUN_0010178e */
void emptyStub13(void) {}   /* FUN_00101795 */
void emptyStub14(void) {}   /* FUN_0010179c */
void emptyStub15(void) {}   /* FUN_001017a3 */
void emptyStub16(void) {}   /* FUN_001017aa */
void emptyStub17(void) {}   /* FUN_001017b1 */
void emptyStub18(void) {}   /* FUN_001017b8 */

/* ===== Test logic ===== */

/* Writable global int at .data 0x00104078 = 1 (Ghidra DAT_00104078); a second int (5) follows
   at 0x0010407c but is not referenced by the test logic. */
int globalTrue = 1;

/* FUN_001011f9 @ 0x001011f9: malloc(100) is freed, then freed again -> double free. */
void bad(void)
{
    char *data = NULL;
    if (globalTrue) {
        data = (char *)malloc(100 * sizeof(char));
        if (data == NULL)
            exit(-1);
        free(data);
    }
    if (globalTrue) {
        free(data);                      /* second free of the same pointer */
    }
}

/* FUN_00101257 @ 0x00101257: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

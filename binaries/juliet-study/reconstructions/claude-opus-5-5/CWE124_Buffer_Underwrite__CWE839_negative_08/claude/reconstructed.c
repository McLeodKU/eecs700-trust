/*
 * Claude reconstruction of CWE124_Buffer_Underwrite__CWE839_negative_08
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

/* FUN_001012bb @ 0x001012bb: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012dd @ 0x001012dd: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010130e @ 0x0010130e */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101335 @ 0x00101335 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101360 @ 0x00101360 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_00101397 @ 0x00101397 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013c1 @ 0x001013c1: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_001013eb @ 0x001013eb */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101415 @ 0x00101415: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_0010143f @ 0x0010143f: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101475 @ 0x00101475 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_0010149c @ 0x0010149c */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014c6 @ 0x001014c6 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_001014f3 @ 0x001014f3: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101525 @ 0x00101525 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_00101587 @ 0x00101587: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101667 @ 0x00101667: wide variant */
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

/* FUN_00101722 @ 0x00101722 */
int globalReturnsTrue(void) { return 1; }

/* FUN_0010172d @ 0x0010172d */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101738 @ 0x00101738 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101756 .. FUN_001017cd: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101756 */
void emptyStub02(void) {}   /* FUN_0010175d */
void emptyStub03(void) {}   /* FUN_00101764 */
void emptyStub04(void) {}   /* FUN_0010176b */
void emptyStub05(void) {}   /* FUN_00101772 */
void emptyStub06(void) {}   /* FUN_00101779 */
void emptyStub07(void) {}   /* FUN_00101780 */
void emptyStub08(void) {}   /* FUN_00101787 */
void emptyStub09(void) {}   /* FUN_0010178e */
void emptyStub10(void) {}   /* FUN_00101795 */
void emptyStub11(void) {}   /* FUN_0010179c */
void emptyStub12(void) {}   /* FUN_001017a3 */
void emptyStub13(void) {}   /* FUN_001017aa */
void emptyStub14(void) {}   /* FUN_001017b1 */
void emptyStub15(void) {}   /* FUN_001017b8 */
void emptyStub16(void) {}   /* FUN_001017bf */
void emptyStub17(void) {}   /* FUN_001017c6 */
void emptyStub18(void) {}   /* FUN_001017cd */

/* ===== Test logic ===== */

/* FUN_001011c9 @ 0x001011c9: returns 1 (guard predicate, called twice). */
static int staticReturnsTrue(void) { return 1; }

/* FUN_001011d4 @ 0x001011d4: returns 0; no callers observed. */
static int staticReturnsFalse(void) { return 0; }

/* FUN_001011df @ 0x001011df: index set to -5, then used to write into a 10-int stack array
   with only an upper-bound check -> stack buffer underwrite. */
void bad(void)
{
    int data = -1;
    if (staticReturnsTrue()) {
        data = -5;
    }
    if (staticReturnsTrue()) {
        int i;
        int buffer[10] = { 0 };
        if (data < 10) {               /* only upper bound checked */
            buffer[data] = 1;          /* buffer[-5]: write before start of array */
            for (i = 0; i < 10; i++)
                printIntLine(buffer[i]);
        } else {
            printLine("ERROR: Array index is negative.");   /* message text as in binary */
        }
    }
}

/* FUN_0010126c @ 0x0010126c: main */
int main(void)
{
    (void)staticReturnsFalse;   /* no call; keeps the unused function present */
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

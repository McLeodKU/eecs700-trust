/*
 * Claude reconstruction of CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04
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

/* FUN_001012e2 @ 0x001012e2: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101304 @ 0x00101304: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101335 @ 0x00101335 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010135c @ 0x0010135c */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101387 @ 0x00101387 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013be @ 0x001013be */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013e8 @ 0x001013e8: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101412 @ 0x00101412 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010143c @ 0x0010143c: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101466 @ 0x00101466: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_0010149c @ 0x0010149c */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014c3 @ 0x001014c3 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014ed @ 0x001014ed */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010151a @ 0x0010151a: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010154c @ 0x0010154c */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015ae @ 0x001015ae: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_0010168e @ 0x0010168e: wide variant */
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

/* FUN_00101749 @ 0x00101749 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101754 @ 0x00101754 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010175f @ 0x0010175f */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010177d .. FUN_001017f4: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010177d */
void emptyStub02(void) {}   /* FUN_00101784 */
void emptyStub03(void) {}   /* FUN_0010178b */
void emptyStub04(void) {}   /* FUN_00101792 */
void emptyStub05(void) {}   /* FUN_00101799 */
void emptyStub06(void) {}   /* FUN_001017a0 */
void emptyStub07(void) {}   /* FUN_001017a7 */
void emptyStub08(void) {}   /* FUN_001017ae */
void emptyStub09(void) {}   /* FUN_001017b5 */
void emptyStub10(void) {}   /* FUN_001017bc */
void emptyStub11(void) {}   /* FUN_001017c3 */
void emptyStub12(void) {}   /* FUN_001017ca */
void emptyStub13(void) {}   /* FUN_001017d1 */
void emptyStub14(void) {}   /* FUN_001017d8 */
void emptyStub15(void) {}   /* FUN_001017df */
void emptyStub16(void) {}   /* FUN_001017e6 */
void emptyStub17(void) {}   /* FUN_001017ed */
void emptyStub18(void) {}   /* FUN_001017f4 */

/* ===== Test logic ===== */

/* Guard at 0x001011fc: "mov $1,%eax; test %eax,%eax; je" -> compile-time constant true.
   Ghidra drops it; restored here to preserve control flow. */
static const int STATIC_CONST_TRUE = 1;

/* FUN_001011e9 @ 0x001011e9: 100-byte source filled with 99 'A' + NUL is strcpy'd into a
   50-byte zeroed stack buffer -> stack buffer overflow. */
void bad(void)
{
    char *data;
    char dataBuffer[100];
    data = dataBuffer;
    if (STATIC_CONST_TRUE) {
        memset(data, 'A', 100 - 1);
        data[100 - 1] = '\0';
    }
    {
        char dest[50] = "";
        strcpy(dest, data);            /* 99 chars + NUL into 50 bytes: overflow */
        printLine(data);
    }
}

/* FUN_00101293 @ 0x00101293: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

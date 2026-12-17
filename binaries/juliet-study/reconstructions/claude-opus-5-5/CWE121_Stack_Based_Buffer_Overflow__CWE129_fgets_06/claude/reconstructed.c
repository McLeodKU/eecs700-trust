/*
 * Claude reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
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

/* FUN_00101303 @ 0x00101303: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101325 @ 0x00101325: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101356 @ 0x00101356 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010137d @ 0x0010137d */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013a8 @ 0x001013a8 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013df @ 0x001013df */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101409 @ 0x00101409: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101433 @ 0x00101433 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010145d @ 0x0010145d: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101487 @ 0x00101487: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014bd @ 0x001014bd */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014e4 @ 0x001014e4 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_0010150e @ 0x0010150e */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010153b @ 0x0010153b: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010156d @ 0x0010156d */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015cf @ 0x001015cf: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016af @ 0x001016af: wide variant */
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

/* FUN_0010176a @ 0x0010176a */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101775 @ 0x00101775 */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101780 @ 0x00101780 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010179e .. FUN_00101815: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010179e */
void emptyStub02(void) {}   /* FUN_001017a5 */
void emptyStub03(void) {}   /* FUN_001017ac */
void emptyStub04(void) {}   /* FUN_001017b3 */
void emptyStub05(void) {}   /* FUN_001017ba */
void emptyStub06(void) {}   /* FUN_001017c1 */
void emptyStub07(void) {}   /* FUN_001017c8 */
void emptyStub08(void) {}   /* FUN_001017cf */
void emptyStub09(void) {}   /* FUN_001017d6 */
void emptyStub10(void) {}   /* FUN_001017dd */
void emptyStub11(void) {}   /* FUN_001017e4 */
void emptyStub12(void) {}   /* FUN_001017eb */
void emptyStub13(void) {}   /* FUN_001017f2 */
void emptyStub14(void) {}   /* FUN_001017f9 */
void emptyStub15(void) {}   /* FUN_00101800 */
void emptyStub16(void) {}   /* FUN_00101807 */
void emptyStub17(void) {}   /* FUN_0010180e */
void emptyStub18(void) {}   /* FUN_00101815 */

/* ===== Test logic ===== */

/* The binary contains two "mov $5,%eax; cmp $5,%eax; jne" guards (0x1011f8 and 0x10124f):
   a compile-time constant 5 compared with 5.  Ghidra folds them away as always-true; they
   are restored here as a constant comparison to preserve the original control flow. */
static const int STATIC_CONST_FIVE = 5;

/* FUN_001011e9 @ 0x001011e9: reads an integer index from stdin and writes into a
   10-int stack array; only a lower-bound (negative) check is performed. */
void bad(void)
{
    int data = -1;
    if (STATIC_CONST_FIVE == 5) {
        char inputBuffer[14] = "";
        if (fgets(inputBuffer, 14, stdin) != NULL)
            data = atoi(inputBuffer);
        else
            printLine("fgets() failed.");
    }
    if (STATIC_CONST_FIVE == 5) {
        int i;
        int buffer[10] = { 0 };
        if (data >= 0) {
            buffer[data] = 1;          /* no upper-bound check: stack out-of-bounds write */
            for (i = 0; i < 10; i++)
                printIntLine(buffer[i]);
        } else {
            printLine("ERROR: Array index is negative.");
        }
    }
}

/* FUN_001012b4 @ 0x001012b4: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

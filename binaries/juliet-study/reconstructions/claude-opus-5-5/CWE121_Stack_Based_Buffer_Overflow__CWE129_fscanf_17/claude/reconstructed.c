/*
 * Claude reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17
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

/* FUN_001012dc @ 0x001012dc: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001012fe @ 0x001012fe: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_0010132f @ 0x0010132f */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101356 @ 0x00101356 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101381 @ 0x00101381 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013b8 @ 0x001013b8 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_001013e2 @ 0x001013e2: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_0010140c @ 0x0010140c */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_00101436 @ 0x00101436: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101460 @ 0x00101460: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101496 @ 0x00101496 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014bd @ 0x001014bd */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_001014e7 @ 0x001014e7 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101514 @ 0x00101514: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101546 @ 0x00101546 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015a8 @ 0x001015a8: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101688 @ 0x00101688: wide variant */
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

/* FUN_00101743 @ 0x00101743 */
int globalReturnsTrue(void) { return 1; }

/* FUN_0010174e @ 0x0010174e */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101759 @ 0x00101759 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101777 .. FUN_001017ee: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101777 */
void emptyStub02(void) {}   /* FUN_0010177e */
void emptyStub03(void) {}   /* FUN_00101785 */
void emptyStub04(void) {}   /* FUN_0010178c */
void emptyStub05(void) {}   /* FUN_00101793 */
void emptyStub06(void) {}   /* FUN_0010179a */
void emptyStub07(void) {}   /* FUN_001017a1 */
void emptyStub08(void) {}   /* FUN_001017a8 */
void emptyStub09(void) {}   /* FUN_001017af */
void emptyStub10(void) {}   /* FUN_001017b6 */
void emptyStub11(void) {}   /* FUN_001017bd */
void emptyStub12(void) {}   /* FUN_001017c4 */
void emptyStub13(void) {}   /* FUN_001017cb */
void emptyStub14(void) {}   /* FUN_001017d2 */
void emptyStub15(void) {}   /* FUN_001017d9 */
void emptyStub16(void) {}   /* FUN_001017e0 */
void emptyStub17(void) {}   /* FUN_001017e7 */
void emptyStub18(void) {}   /* FUN_001017ee */

/* ===== Test logic ===== */

/* FUN_001011d9 @ 0x001011d9: reads an int with fscanf("%d") inside a single-iteration loop,
   then (in a second single-iteration loop) writes into a 10-int stack array with only a
   negative-index check. */
void bad(void)
{
    int i, j;
    int data = -1;
    for (i = 0; i < 1; i++) {
        fscanf(stdin, "%d", &data);   /* return value ignored, as in the binary */
    }
    for (j = 0; j < 1; j++) {
        int k;
        int buffer[10] = { 0 };
        if (data >= 0) {
            buffer[data] = 1;          /* no upper-bound check: stack out-of-bounds write */
            for (k = 0; k < 10; k++)
                printIntLine(buffer[k]);
        } else {
            printLine("ERROR: Array index is negative.");
        }
    }
}

/* FUN_0010128d @ 0x0010128d: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

/*
 * Claude reconstruction of CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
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

/* FUN_0010138c @ 0x0010138c: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_001013ae @ 0x001013ae: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_001013df @ 0x001013df */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_00101406 @ 0x00101406 */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_00101431 @ 0x00101431 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_00101468 @ 0x00101468 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101492 @ 0x00101492: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_001014bc @ 0x001014bc */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_001014e6 @ 0x001014e6: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101510 @ 0x00101510: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101546 @ 0x00101546 */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_0010156d @ 0x0010156d */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_00101597 @ 0x00101597 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_001015c4 @ 0x001015c4: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_001015f6 @ 0x001015f6 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_00101658 @ 0x00101658: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_00101738 @ 0x00101738: wide variant */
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

/* FUN_001017f3 @ 0x001017f3 */
int globalReturnsTrue(void) { return 1; }

/* FUN_001017fe @ 0x001017fe */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101809 @ 0x00101809 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_00101827 .. FUN_0010189e: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_00101827 */
void emptyStub02(void) {}   /* FUN_0010182e */
void emptyStub03(void) {}   /* FUN_00101835 */
void emptyStub04(void) {}   /* FUN_0010183c */
void emptyStub05(void) {}   /* FUN_00101843 */
void emptyStub06(void) {}   /* FUN_0010184a */
void emptyStub07(void) {}   /* FUN_00101851 */
void emptyStub08(void) {}   /* FUN_00101858 */
void emptyStub09(void) {}   /* FUN_0010185f */
void emptyStub10(void) {}   /* FUN_00101866 */
void emptyStub11(void) {}   /* FUN_0010186d */
void emptyStub12(void) {}   /* FUN_00101874 */
void emptyStub13(void) {}   /* FUN_0010187b */
void emptyStub14(void) {}   /* FUN_00101882 */
void emptyStub15(void) {}   /* FUN_00101889 */
void emptyStub16(void) {}   /* FUN_00101890 */
void emptyStub17(void) {}   /* FUN_00101897 */
void emptyStub18(void) {}   /* FUN_0010189e */

/* ===== Test logic ===== */

/* FUN_00101219 @ 0x00101219: index read from stdin, copied through two int locals, used to
   write into a 10-int heap buffer with only a negative-index check. */
void bad(void)
{
    int data = -1;
    {
        char inputBuffer[14] = "";
        if (fgets(inputBuffer, 14, stdin) != NULL)
            data = atoi(inputBuffer);
        else
            printLine("fgets() failed.");
    }
    {
        int dataCopy = data;            /* Ghidra local_14 */
        int data2 = dataCopy;           /* Ghidra local_18 */
        int i;
        int *buffer = (int *)malloc(10 * sizeof(int));
        if (buffer == NULL)
            exit(-1);
        for (i = 0; i < 10; i++)
            buffer[i] = 0;
        if (data2 >= 0) {
            buffer[data2] = 1;          /* no upper-bound check: heap out-of-bounds write */
            for (i = 0; i < 10; i++)
                printIntLine(buffer[i]);
        } else {
            printLine("ERROR: Array index is negative.");
        }
        free(buffer);
    }
}

/* FUN_0010133d @ 0x0010133d: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

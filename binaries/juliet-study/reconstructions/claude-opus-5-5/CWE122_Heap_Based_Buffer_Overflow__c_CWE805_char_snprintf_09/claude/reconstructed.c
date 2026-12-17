/*
 * Claude reconstruction of CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09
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

/* FUN_00101301 @ 0x00101301: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101323 @ 0x00101323: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101354 @ 0x00101354 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010137b @ 0x0010137b */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013a6 @ 0x001013a6 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013dd @ 0x001013dd */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101407 @ 0x00101407: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101431 @ 0x00101431 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010145b @ 0x0010145b: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101485 @ 0x00101485: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014bb @ 0x001014bb */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014e2 @ 0x001014e2 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_0010150c @ 0x0010150c */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_00101539 @ 0x00101539: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010156b @ 0x0010156b */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015cd @ 0x001015cd: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016ad @ 0x001016ad: wide variant */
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

/* FUN_00101768 @ 0x00101768 */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101773 @ 0x00101773 */
int globalReturnsFalse(void) { return 0; }

/* FUN_0010177e @ 0x0010177e */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_0010179c .. FUN_00101813: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_0010179c */
void emptyStub02(void) {}   /* FUN_001017a3 */
void emptyStub03(void) {}   /* FUN_001017aa */
void emptyStub04(void) {}   /* FUN_001017b1 */
void emptyStub05(void) {}   /* FUN_001017b8 */
void emptyStub06(void) {}   /* FUN_001017bf */
void emptyStub07(void) {}   /* FUN_001017c6 */
void emptyStub08(void) {}   /* FUN_001017cd */
void emptyStub09(void) {}   /* FUN_001017d4 */
void emptyStub10(void) {}   /* FUN_001017db */
void emptyStub11(void) {}   /* FUN_001017e2 */
void emptyStub12(void) {}   /* FUN_001017e9 */
void emptyStub13(void) {}   /* FUN_001017f0 */
void emptyStub14(void) {}   /* FUN_001017f7 */
void emptyStub15(void) {}   /* FUN_001017fe */
void emptyStub16(void) {}   /* FUN_00101805 */
void emptyStub17(void) {}   /* FUN_0010180c */
void emptyStub18(void) {}   /* FUN_00101813 */

/* ===== Test logic ===== */

/* Read-only global at .rodata 0x0010208c with value 1, tested at 0x00101229
   ("mov mem,%eax; test; je").  Ghidra folds the read and drops the branch. */
const int GLOBAL_CONST_TRUE = 1;

/* FUN_00101219 @ 0x00101219: 50-byte heap buffer receives snprintf(..., 100, "%s", src) of a
   99-char string -> heap overflow (size argument exceeds allocation). */
void bad(void)
{
    char *data = NULL;
    if (GLOBAL_CONST_TRUE) {
        data = (char *)malloc(50 * sizeof(char));
        if (data == NULL)
            exit(-1);
        data[0] = '\0';
    }
    {
        char source[100];
        memset(source, 'C', 100 - 1);
        source[100 - 1] = '\0';
        snprintf(data, 100, "%s", source);   /* writes up to 100 bytes into 50 */
        printLine(data);
        free(data);
    }
}

/* FUN_001012b2 @ 0x001012b2: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

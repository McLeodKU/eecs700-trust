/*
 * Claude reconstruction of CWE126_Buffer_Overread__malloc_char_memcpy_31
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

/* FUN_00101333 @ 0x00101333: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101355 @ 0x00101355: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101386 @ 0x00101386 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_001013ad @ 0x001013ad */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013d8 @ 0x001013d8 */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_0010140f @ 0x0010140f */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_00101439 @ 0x00101439: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101463 @ 0x00101463 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010148d @ 0x0010148d: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_001014b7 @ 0x001014b7: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014ed @ 0x001014ed */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_00101514 @ 0x00101514 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_0010153e @ 0x0010153e */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010156b @ 0x0010156b: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010159d @ 0x0010159d */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015ff @ 0x001015ff: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016df @ 0x001016df: wide variant */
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

/* FUN_0010179a @ 0x0010179a */
int globalReturnsTrue(void) { return 1; }

/* FUN_001017a5 @ 0x001017a5 */
int globalReturnsFalse(void) { return 0; }

/* FUN_001017b0 @ 0x001017b0 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_001017ce .. FUN_00101845: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_001017ce */
void emptyStub02(void) {}   /* FUN_001017d5 */
void emptyStub03(void) {}   /* FUN_001017dc */
void emptyStub04(void) {}   /* FUN_001017e3 */
void emptyStub05(void) {}   /* FUN_001017ea */
void emptyStub06(void) {}   /* FUN_001017f1 */
void emptyStub07(void) {}   /* FUN_001017f8 */
void emptyStub08(void) {}   /* FUN_001017ff */
void emptyStub09(void) {}   /* FUN_00101806 */
void emptyStub10(void) {}   /* FUN_0010180d */
void emptyStub11(void) {}   /* FUN_00101814 */
void emptyStub12(void) {}   /* FUN_0010181b */
void emptyStub13(void) {}   /* FUN_00101822 */
void emptyStub14(void) {}   /* FUN_00101829 */
void emptyStub15(void) {}   /* FUN_00101830 */
void emptyStub16(void) {}   /* FUN_00101837 */
void emptyStub17(void) {}   /* FUN_0010183e */
void emptyStub18(void) {}   /* FUN_00101845 */

/* ===== Test logic ===== */

/* FUN_00101229 @ 0x00101229: 50-byte heap string (49 'A'); pointer copied through two locals;
   memcpy into a 100-byte stack buffer using strlen(dest) = 99 -> reads 99 bytes from a 50-byte
   heap block (heap buffer over-read). */
void bad(void)
{
    char *data = NULL;
    data = (char *)malloc(50 * sizeof(char));
    if (data == NULL)
        exit(-1);
    memset(data, 'A', 50 - 1);
    data[50 - 1] = '\0';
    {
        char *dataCopy = data;          /* Ghidra local_18 */
        char *data2 = dataCopy;         /* Ghidra local_20 */
        {
            char dest[100];
            memset(dest, 'C', 100 - 1);
            dest[100 - 1] = '\0';
            memcpy(dest, data2, strlen(dest) * sizeof(char));   /* 99 bytes from 50-byte block */
            dest[100 - 1] = '\0';
            printLine(dest);
            free(data2);
        }
    }
}

/* FUN_001012e4 @ 0x001012e4: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

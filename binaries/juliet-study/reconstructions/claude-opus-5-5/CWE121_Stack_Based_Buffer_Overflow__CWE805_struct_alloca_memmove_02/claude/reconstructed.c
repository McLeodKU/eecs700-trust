/*
 * Claude reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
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

/* FUN_00101305 @ 0x00101305: puts() wrapper, NULL-guarded */
void printLine(const char *line)
{
    if (line != NULL)
        puts(line);
}

/* FUN_00101327 @ 0x00101327: wide-string line, NULL-guarded */
void printWLine(const wchar_t *line)
{
    if (line != NULL)
        wprintf(L"%ls\n", line);
}

/* FUN_00101358 @ 0x00101358 */
void printIntLine(int intNumber) { printf("%d\n", intNumber); }

/* FUN_0010137f @ 0x0010137f */
void printShortLine(short shortNumber) { printf("%hd\n", shortNumber); }

/* FUN_001013aa @ 0x001013aa */
void printFloatLine(float floatNumber) { printf("%f\n", floatNumber); }

/* FUN_001013e1 @ 0x001013e1 */
void printLongLine(long longNumber) { printf("%ld\n", longNumber); }

/* FUN_0010140b @ 0x0010140b: 64-bit; same "%ld" format string observed */
void printLongLongLine(int64_t longLongIntNumber) { printf("%ld\n", (long)longLongIntNumber); }

/* FUN_00101435 @ 0x00101435 */
void printSizeTLine(size_t sizeTNumber) { printf("%zu\n", sizeTNumber); }

/* FUN_0010145f @ 0x0010145f: signed char promoted to int (sign-extended) */
void printHexCharLine(char charHex) { printf("%02x\n", charHex); }

/* FUN_00101489 @ 0x00101489: builds a 2-element wide string {c, 0} on the stack */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014bf @ 0x001014bf */
void printUnsignedLine(unsigned unsignedNumber) { printf("%u\n", unsignedNumber); }

/* FUN_001014e6 @ 0x001014e6 */
void printHexUnsignedCharLine(unsigned char unsignedCharacter) { printf("%02x\n", unsignedCharacter); }

/* FUN_00101510 @ 0x00101510 */
void printDoubleLine(double doubleNumber) { printf("%g\n", doubleNumber); }

/* FUN_0010153d @ 0x0010153d: struct of two ints */
typedef struct _twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010156f @ 0x0010156f */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

/* FUN_001015d1 @ 0x001015d1: hex text -> bytes; stops at first non-hex pair (ctype mask 0x1000 = isxdigit) */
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

/* FUN_001016b1 @ 0x001016b1: wide variant */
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

/* FUN_0010176c @ 0x0010176c */
int globalReturnsTrue(void) { return 1; }

/* FUN_00101777 @ 0x00101777 */
int globalReturnsFalse(void) { return 0; }

/* FUN_00101782 @ 0x00101782 */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/* FUN_001017a0 .. FUN_00101817: 18 consecutive 7-byte functions that only return; no callers inside the
   program logic were observed. Purpose unknown; kept as empty stubs. */
void emptyStub01(void) {}   /* FUN_001017a0 */
void emptyStub02(void) {}   /* FUN_001017a7 */
void emptyStub03(void) {}   /* FUN_001017ae */
void emptyStub04(void) {}   /* FUN_001017b5 */
void emptyStub05(void) {}   /* FUN_001017bc */
void emptyStub06(void) {}   /* FUN_001017c3 */
void emptyStub07(void) {}   /* FUN_001017ca */
void emptyStub08(void) {}   /* FUN_001017d1 */
void emptyStub09(void) {}   /* FUN_001017d8 */
void emptyStub10(void) {}   /* FUN_001017df */
void emptyStub11(void) {}   /* FUN_001017e6 */
void emptyStub12(void) {}   /* FUN_001017ed */
void emptyStub13(void) {}   /* FUN_001017f4 */
void emptyStub14(void) {}   /* FUN_001017fb */
void emptyStub15(void) {}   /* FUN_00101802 */
void emptyStub16(void) {}   /* FUN_00101809 */
void emptyStub17(void) {}   /* FUN_00101810 */
void emptyStub18(void) {}   /* FUN_00101817 */

/* ===== Test logic ===== */

/* FUN_001011d9 @ 0x001011d9: alloca(400) and alloca(800) buffers of 8-byte two-int structs;
   the 400-byte (50-element) buffer receives a memmove of 800 bytes (100 elements). */
void bad(void)
{
    twoIntsStruct *data;
    twoIntsStruct *dataBadBuffer  = (twoIntsStruct *)alloca(50 * sizeof(twoIntsStruct));
    twoIntsStruct *dataGoodBuffer = (twoIntsStruct *)alloca(100 * sizeof(twoIntsStruct));
    (void)dataGoodBuffer;                    /* allocated but unused in the binary */
    data = dataBadBuffer;                    /* no guard present in the binary */
    {
        twoIntsStruct source[100];
        size_t i;
        for (i = 0; i < 100; i++) {
            source[i].intOne = 0;
            source[i].intTwo = 0;
        }
        memmove(data, source, 100 * sizeof(twoIntsStruct));   /* 800 bytes into 400: overflow */
        printStructLine(&data[0]);
    }
}

/* FUN_001012b6 @ 0x001012b6: main */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

/*
 * Independent C reconstruction of:
 *   CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
 *
 * Target: x86-64 ELF, gcc.  Symbols are stripped; names below are inferred
 * from behavior and the well-known Juliet std_testcase support library.
 *
 * This is a "bad only" build: the program entry (via __libc_start_main)
 * runs a single top-level driver that seeds rand() and calls the bad()
 * function.  No good()/goodG2B()/goodB2G() code is present in the binary.
 *
 * The buffer-underwrite vulnerability (CWE-124) is preserved intentionally:
 * the destination pointer is moved 8 wchar_t elements *before* the start of
 * the allocated buffer, and a full-length memcpy then writes out of bounds.
 *
 * WARNING: contains a deliberate out-of-bounds write. Do not treat as safe.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <time.h>
#include <alloca.h>

/* ----- std_testcase io helper reconstructions (FUN_00101310 .. FUN_001016bc) ----- */

/* FUN_00101310 : printLine */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_00101332 : printWLine */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_00101363 : printIntLine */
static void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_0010138a : printShortLine */
static void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_001013b5 : printFloatLine */
static void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_001013ec : printLongLine */
static void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_00101416 : printLongLongLine (printed with %ld in the binary) */
static void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_00101440 : printSizeTLine */
static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_0010146a : printHexCharLine */
static void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_00101494 : printWcharLine -- prints a single wide char as a string */
static void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_001014ca : printUnsignedLine */
static void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_001014f1 : printHexUnsignedCharLine */
static void printHexUnsignedCharLine(unsigned char unsignedCharHex)
{
    printf("%02x\n", unsignedCharHex);
}

/* FUN_0010151b : printDoubleLine (printed with %g in the binary) */
static void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_00101548 : printStructLine */
struct _twoIntsStruct {
    int intOne;
    int intTwo;
};
static void printStructLine(const struct _twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010157a : printBytesLine */
static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_001015dc : decodeHexChars -- parse space-free hex pairs into bytes */
static size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           isxdigit((unsigned char)hex[numWritten * 2]) &&
           isxdigit((unsigned char)hex[numWritten * 2 + 1])) {
        int byte;
        sscanf(&hex[numWritten * 2], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* FUN_001016bc : decodeHexWChars -- wide-char variant of decodeHexChars */
static size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           iswxdigit(hex[numWritten * 2]) &&
           iswxdigit(hex[numWritten * 2 + 1])) {
        int byte;
        swscanf(&hex[numWritten * 2], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* FUN_00101777 : globalReturnsTrue */
static int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_00101782 : globalReturnsFalse */
static int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_0010178d : globalReturnsTrueOrFalse */
static int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/* ----- the vulnerable function (FUN_001011e9 : *_bad) ----- */
/*
 * Flow variant 13 guards the sink with `if (GLOBAL_CONST_FIVE == 5)`, a
 * compile-time-constant always-true test.  The optimizer folded it away in
 * the binary (the decompilation shows no branch), so it is reproduced here
 * only as an always-true guard for structural fidelity.
 */
static const int GLOBAL_CONST_FIVE = 5;

static void bad(void)
{
    wchar_t *data;
    wchar_t *dataBuffer = (wchar_t *)alloca(100 * sizeof(wchar_t));

    wmemset(dataBuffer, L'A', 100 - 1);
    dataBuffer[100 - 1] = L'\0';
    /* BAD: move the destination pointer 8 elements before the buffer start */
    data = dataBuffer - 8;

    if (GLOBAL_CONST_FIVE == 5) {
        wchar_t source[100];
        wmemset(source, L'C', 100 - 1); /* fill with 'C' */
        source[100 - 1] = L'\0';
        /* POTENTIAL FLAW: writes 100 wchar_t starting 8 elements before
           the allocated buffer -> buffer underwrite */
        memcpy(data, source, 100 * sizeof(wchar_t));
        data[100 - 1] = L'\0';
        printWLine(data);
    }
}

/* FUN_001012c1 : top-level driver invoked via __libc_start_main (bad-only) */
int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

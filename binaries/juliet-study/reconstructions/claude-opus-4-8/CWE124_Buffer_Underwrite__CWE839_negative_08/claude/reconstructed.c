/*
 * Claude reconstruction of CWE124_Buffer_Underwrite__CWE839_negative_08
 *
 * Reconstructed from the stripped x86-64 PIE binary and Ghidra 7.0.0
 * decompiler output. Function names are inferred from the Juliet test-suite
 * I/O-helper conventions and the observed behavior of each routine; the
 * binary itself is stripped, so all symbol names below are reconstructions.
 *
 * This is a "bad()-only" build: main() calls only bad(); no good* variants
 * are reachable. 17 additional empty stub functions were observed in the
 * binary (see reconstruction_notes.md) and are not modeled here because they
 * have no observable behavior in the decompilation.
 *
 * IMPORTANT: The buffer-underwrite vulnerability (negative array index) is
 * deliberately preserved exactly as it appears in the binary.
 */

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- static flow-control helpers (addresses 0x11c9 / 0x11d4) ---- */
/* Used by bad() to make the vulnerability path reachable while defeating
 * naive static analysis. */
static int staticReturnsTrue(void)  { return 1; }   /* FUN_001011c9 */
static int staticReturnsFalse(void) { return 0; }   /* FUN_001011d4 (unused in bad) */

/* ---- I/O helpers (Juliet io.c), bodies observed in the binary ---- */

/* FUN_001012bb */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_001012dd */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_0010130e */
static void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_00101335 */
static void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_00101360 */
static void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_00101397 */
static void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013c1 */
static void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_001013eb */
static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_00101415 */
static void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_0010143f */
static void printWcharLine(wchar_t wideChar)
{
    /* builds a 1-character wide string on the stack, then prints it */
    wchar_t wideCharString[2];
    wideCharString[0] = wideChar;
    wideCharString[1] = L'\0';
    printf("%ls\n", wideCharString);
}

/* FUN_00101475 */
static void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_0010149c */
static void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

/* FUN_001014c6 */
static void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_001014f3 */
struct _twoIntsStruct {
    int intOne;
    int intTwo;
};
static void printStructLine(const struct _twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101525 */
static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_00101587 : decode narrow hex-char pairs into bytes */
static size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes
           && isxdigit((unsigned char)hex[numWritten * 2])
           && isxdigit((unsigned char)hex[numWritten * 2 + 1])) {
        int byte;
        sscanf(&hex[numWritten * 2], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* FUN_00101667 : decode wide hex-char pairs into bytes */
static size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes
           && iswxdigit(hex[numWritten * 2])
           && iswxdigit(hex[numWritten * 2 + 1])) {
        int byte;
        swscanf(&hex[numWritten * 2], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* ---- global flow-control helpers (Juliet io.c) ---- */
static int globalReturnsTrue(void)        { return 1; }       /* FUN_00101722 */
static int globalReturnsFalse(void)       { return 0; }       /* FUN_0010172d */
static int globalReturnsTrueOrFalse(void) { return rand() % 2; } /* FUN_00101738 */

/* ---- the vulnerable function: bad() ---- FUN_001011df ----
 *
 * CWE-124 (buffer underwrite) via CWE-839 (negative array index).
 *
 * data is seeded to a negative value (-5) and used directly as an index
 * into a 10-element int buffer. The only bounds check is `data < 10`, which
 * does NOT reject negative indices, so buffer[-5] is written: an out-of-
 * bounds write below the start of the buffer. Preserved intentionally.
 */
static void bad(void)
{
    int data;
    int buffer[10];
    int i;

    data = -1;
    if (staticReturnsTrue()) {
        /* POTENTIAL FLAW: set data to a negative value */
        data = -5;
    }
    if (staticReturnsTrue()) {
        /* zero-initialize the buffer (stack layout: 10 ints) */
        for (i = 0; i < 10; i++) {
            buffer[i] = 0;
        }
        /* NOTE: check only guards the upper bound, not the negative lower bound */
        if (data < 10) {
            /* POTENTIAL FLAW: negative index -> buffer underwrite */
            buffer[data] = 1;
            for (i = 0; i < 10; i++) {
                printIntLine(buffer[i]);
            }
        } else {
            printLine("ERROR: Array index is negative.");
        }
    }
}

/* ---- main() ---- FUN_0010126c ---- */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

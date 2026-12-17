/*
 * Reconstruction of: CWE127_Buffer_Underread__CWE839_negative_07
 * Source binary: ELF x86-64 PIE, gcc (Debian 14.2.0-19) 14.2.0
 *
 * This is an independent C reconstruction based on the binary and Ghidra's
 * decompilation. It is NOT a copy of Ghidra output. The build is a "bad-only"
 * build: main() calls only bad() (the good()/goodG2B variants were compiled
 * out, i.e. OMITGOOD), so they are absent from the binary and from this file.
 *
 * The vulnerability is preserved intentionally (do NOT fix):
 *   CWE-839 (improper validation of array index, negative) leading to
 *   CWE-127 (buffer underread). bad() uses a negative index into a local
 *   array because the bounds check only rejects indices that are too large.
 */

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <wchar.h>
#include <ctype.h>
#include <wctype.h>

/*
 * File-scope "static five" used by the _07 control-flow variant.
 * In the binary this is a writable global (DAT_00104060) initialized to 5.
 * Both guard conditions compare it against 5, so both branches are taken.
 */
static int staticFive = 5;

/* ---- I/O helpers (reconstructed from the Juliet io.c support file) ---- */

static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

static void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

static void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

static void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

static void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

static void printLongLongLine(long long longLongIntNumber)
{
    /* Binary uses the "%ld" conversion here (same as printLongLine). */
    printf("%ld\n", (long)longLongIntNumber);
}

static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

static void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

static void printWcharLine(wchar_t wideChar)
{
    /* Build a 1-char wide string on the stack and print it (matches binary). */
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

static void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

static void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

static void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

static void printStructLine(const int *intArray /* 2 ints */)
{
    printf("%d -- %d\n", intArray[0], intArray[1]);
}

static void printBytes(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/*
 * decodeHexChars: parse pairs of hex digits from a narrow string into bytes.
 * Returns number of bytes decoded. Stops on first non-hex-digit.
 */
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

/*
 * decodeHexWChars: wide-char variant of decodeHexChars.
 */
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

/* ---- global "returns" helpers (present in binary, unused by bad) ---- */

static int globalReturnsTrue(void)
{
    return 1;
}

static int globalReturnsFalse(void)
{
    return 0;
}

static int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/* ---- the vulnerable function ---- */

void CWE127_Buffer_Underread__CWE839_negative_07_bad(void)
{
    int data;
    /* Initialize to a value that will NOT trigger the flaw by itself. */
    data = -1;

    if (staticFive == 5) {
        /* POTENTIAL FLAW: set data to a negative value */
        data = -5;
    }

    if (staticFive == 5) {
        int buffer[10] = { 0 };
        /*
         * POTENTIAL FLAW: the bounds check only rejects indices that are
         * too large; it does not reject negative indices, so a negative
         * 'data' reads before the start of buffer (CWE-127 buffer underread).
         */
        if (data < 10) {
            printIntLine(buffer[data]);
        } else {
            printLine("ERROR: Array index is too big.");
        }
    }
}

/* ---- entry point (bad-only build) ---- */

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    /* seed randomness (matches binary: time(NULL) -> srand) */
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    CWE127_Buffer_Underread__CWE839_negative_07_bad();
    printLine("Finished bad()");

    return 0;
}

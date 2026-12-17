/*
 * Claude independent C reconstruction
 * Binary:          CWE126_Buffer_Overread__malloc_char_memcpy_31 (x86-64 PIE, stripped)
 * Test identifier: CWE126_Buffer_Overread__malloc_char_memcpy_31
 *
 * This is a coherent reconstruction inferred from the Ghidra decompilation and
 * the binary. It is NOT a copy of the decompiler output. Function names below
 * are reconstructed/inferred; the original binary is stripped, so names come
 * from the observable behaviour and the well-known Juliet std_testcase support
 * code. The corresponding stripped Ghidra name (FUN_<addr>) is noted per
 * function.
 *
 * The CWE-126 (Buffer Over-read) defect is intentionally preserved in bad().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- forward declarations of support/print helpers ---- */
static void printLine(const char *line);              /* FUN_0010143b */

/* =========================================================================
 * bad()  -- FUN_00101329
 * The CWE-126 buffer over-read.
 *
 * A 50-byte heap buffer is allocated and filled with 49 'A' characters plus a
 * NUL terminator. A 100-byte stack buffer (99 bytes used in the decompilation,
 * see notes) is filled with 'C' and NUL-terminated at its end, so strlen() of
 * the *destination* returns 99. memcpy then copies that length (99 bytes) out
 * of the 50-byte source allocation -> reads past the end of the heap buffer.
 * The over-read bytes are then printed.
 * ========================================================================= */
static void bad(void)
{
    char   dest[100];
    char  *data;
    size_t n;

    data = NULL;
    data = (char *)malloc(50 * sizeof(char));
    if (data == NULL) {
        exit(-1);
    }
    /* source: 49 'A' + NUL  (50 bytes total) */
    memset(data, 'A', 50 - 1);
    data[50 - 1] = '\0';

    /* destination: 99 'C' then NUL at index 99 (buffer is 100 bytes) */
    memset(dest, 'C', 100 - 1);
    dest[100 - 1] = '\0';

    /* strlen(dest) == 99 : length is taken from the destination, not source */
    n = strlen(dest);

    /* OVER-READ: copies 99 bytes from a 50-byte source buffer (CWE-126) */
    memcpy(dest, data, n);
    dest[100 - 1] = '\0';

    printLine(dest);
    free(data);
}

/* =========================================================================
 * main() -- FUN_001013e8
 * Seeds the PRNG, then invokes bad() bracketed by status messages.
 * ========================================================================= */
int main(void)
{
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

/* =========================================================================
 * std_testcase support / output helpers.
 * These are not reached from main() in this (bad-only) build, but they exist
 * in the binary and are reconstructed to preserve the program's full surface.
 * ========================================================================= */

/* FUN_0010143b */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_00101461 */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_00101496 */
static void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_001014c1 */
static void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_001014f0 */
static void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_0010152b */
static void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_00101559 */
static void printLongLongLine(long longLongIntNumber)
{
    printf("%ld\n", longLongIntNumber);
}

/* FUN_00101587 */
static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_001015b5 */
static void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_001015e3 : prints a single wide character as a NUL-terminated wide string */
static void printWcharLine(wchar_t charWideChar)
{
    wchar_t s[2];
    s[1] = 0;
    s[0] = charWideChar;
    printf("%ls\n", s);
}

/* FUN_0010161d */
static void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_00101648 */
static void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

/* FUN_00101676 */
static void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_001016a7 : prints two ints from a 2-int structure */
static void printStructLine(const int *intTwoIntStruct)
{
    printf("%d -- %d\n", intTwoIntStruct[0], intTwoIntStruct[1]);
}

/* FUN_001016dd : prints length bytes as hex */
static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_00101743 : decodes pairs of hex-digit chars into bytes */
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

/* FUN_00101827 : decodes pairs of hex-digit wide chars into bytes */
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

/* FUN_001018e6 */
static int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_001018f5 */
static int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_00101904 */
static int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/*
 * FUN_00101926 .. FUN_001019e1 : eighteen trivial functions whose bodies are
 * a bare `return;`. They are referenced only via a data/function-pointer table
 * in the binary. Their original semantics cannot be recovered from the stripped
 * binary; reconstructed here as empty stubs to preserve their presence.
 */
static void stub_00101926(void) { }
static void stub_00101931(void) { }
static void stub_0010193c(void) { }
static void stub_00101947(void) { }
static void stub_00101952(void) { }
static void stub_0010195d(void) { }
static void stub_00101968(void) { }
static void stub_00101973(void) { }
static void stub_0010197e(void) { }
static void stub_00101989(void) { }
static void stub_00101994(void) { }
static void stub_0010199f(void) { }
static void stub_001019aa(void) { }
static void stub_001019b5(void) { }
static void stub_001019c0(void) { }
static void stub_001019cb(void) { }
static void stub_001019d6(void) { }
static void stub_001019e1(void) { }

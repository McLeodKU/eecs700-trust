/*
 * Reconstruction of CWE416_Use_After_Free__malloc_free_char_06
 *
 * Independent C reconstruction based on the stripped x86-64 ELF binary and
 * its Ghidra decompilation. The binary is a Juliet-style test case built
 * "bad-only" (the good/goodG2B path is absent). Function names below are
 * inferred from the well-known Juliet io.c helper set and the observed
 * behavior; the originals are stripped (FUN_xxxxxxxx in Ghidra).
 *
 * The use-after-free vulnerability is preserved intentionally (see bad()).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- forward declarations for the print helpers (Juliet io.c) ---- */
static void printLine(const char *line);            /* FUN_001012d7 */
static void printWLine(const wchar_t *line);         /* FUN_001012f9 */

/* ======================================================================
 * bad()  (FUN_00101209)
 *
 * Allocates 100 bytes, fills 99 with 'A' (0x41) and NUL-terminates,
 * frees the buffer, then USES the freed pointer by passing it to
 * printLine(). This is the CWE-416 use-after-free. On allocation
 * failure the program exits(-1).
 * ====================================================================== */
static void bad(void)
{
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        exit(-1);
    }
    memset(data, 'A', 100 - 1);
    data[100 - 1] = '\0';

    free(data);

    /* FLAW: use of pointer after it has been freed */
    printLine(data);
}

/* ======================================================================
 * main()  (FUN_00101288)
 *
 * Seeds the PRNG with the current time, then invokes bad() between two
 * status messages. The good() path is omitted from this build.
 * ====================================================================== */
int main(void)
{
    srand((unsigned int)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

/* ======================================================================
 * Juliet io.c support functions (observed in the binary)
 * ====================================================================== */

/* FUN_001012d7 */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_001012f9 */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_0010132a */
void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_00101351 */
void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_0010137c */
void printFloatLine(float floatNumber)
{
    printf("%f\n", floatNumber);
}

/* FUN_001013b3 */
void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013dd  (prints with %ld in the binary, same as printLongLine) */
void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_00101407 */
void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_00101431 */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_0010145b */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

/* FUN_00101491 */
void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_001014b8 */
void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

/* FUN_001014e2 */
void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_0010150f */
struct _twoIntsStruct { int intOne; int intTwo; };
void printStructLine(const struct _twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_00101541 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; ++i) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_001015a3
 * Decodes pairs of ASCII hex digits into bytes until a non-hexdigit is
 * found or numBytes bytes have been produced. Uses sscanf with "%02x". */
size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           isxdigit((unsigned char)hex[numWritten * 2]) &&
           isxdigit((unsigned char)hex[numWritten * 2 + 1])) {
        int byte;
        sscanf(&hex[numWritten * 2], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        ++numWritten;
    }
    return numWritten;
}

/* FUN_00101683
 * Wide-character analogue of decodeHexChars, using iswxdigit and
 * swscanf with L"%02x". */
size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           iswxdigit(hex[numWritten * 2]) &&
           iswxdigit(hex[numWritten * 2 + 1])) {
        int byte;
        swscanf(&hex[numWritten * 2], L"%02x", &byte);
        bytes[numWritten] = (char)byte;
        ++numWritten;
    }
    return numWritten;
}

/* FUN_0010173e */
int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_00101749 */
int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_00101754 */
int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

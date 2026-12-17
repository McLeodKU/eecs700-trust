/*
 * Independent C reconstruction of:
 *   CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
 *
 * Reconstructed from the binary + Ghidra decompilation only.
 * This is a "bad-only" build: main() invokes only the bad() path.
 *
 * VULNERABILITY (preserved intentionally):
 *   bad() allocates a 10-byte heap buffer, fills a local stack buffer with the
 *   11-byte string "AAAAAAAAAA\0" (10 'A' + NUL), then memmove()s strlen()+1 = 11
 *   bytes into the 10-byte heap buffer -> 1-byte heap buffer overflow
 *   (CWE122 heap buffer overflow caused by CWE193 off-by-one length error).
 *
 * Original symbol names were stripped; names used here for the io/support
 * helpers are INFERRED from format strings and behavior (see reconstruction_notes.md).
 * The Juliet "_07" flow variant guards the bad path with `if (staticFive == 5)`.
 * In the binary this is the global DAT_00104088, observed to hold the value 5.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* Global constant used as the branch guard (DAT_00104088 == 5 in the binary). */
static const int staticFive = 5;

/* ---- inferred io.c support helpers (names inferred from format strings) ---- */

/* FUN_001012f5 */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_00101317 */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_00101348 */
static void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_0010136f : prints a short with "%hd\n" */
static void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_0010139a : float promoted to double, printed with "%f\n" */
static void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_001013d1 : "%ld\n" */
static void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013fb : "%ld\n" (distinct function; long long on LP64) */
static void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_00101425 : "%zu\n" */
static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_0010144f : signed char printed as "%02x\n" */
static void printHexCharLine(char charHex)
{
    printf("%02x\n", (int)charHex);
}

/* FUN_00101479 : builds a 1-wchar NUL-terminated string on the stack, "%ls\n" */
static void printWcharLine(wchar_t wcharHex)
{
    wchar_t s[2];
    s[0] = wcharHex;
    s[1] = 0;
    printf("%ls\n", (char *)s);   /* matches binary: printf (not wprintf) on &local */
}

/* FUN_001014af : "%u\n" */
static void printUnsignedLine(unsigned int unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_001014d6 : unsigned char printed as "%02x\n" */
static void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

/* FUN_00101500 : "%g\n" (double) */
static void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_0010152d : prints two ints from a struct-like pair, "%d -- %d\n" */
struct _twoIntsStruct { int intOne; int intTwo; };
static void printStructLine(const struct _twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n", structTwoIntsStruct->intOne, structTwoIntsStruct->intTwo);
}

/* FUN_0010155f : prints a byte buffer as hex, no separators */
static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_001015c1 : decode narrow hex-char pairs ("%02x") into bytes */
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

/* FUN_001016a1 : decode wide hex-char pairs (L"%02x") into bytes */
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

/* FUN_0010175c / FUN_00101767 / FUN_00101772 : Juliet global predicates */
static int globalReturnsTrue(void)        { return 1; }
static int globalReturnsFalse(void)       { return 0; }
static int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/*
 * 18 additional no-op functions (FUN_00101790 .. FUN_00101807) exist in .text,
 * each compiling to an empty body `{ }`. They are not reachable from main/bad
 * and their original source identities could not be determined from the binary;
 * they are omitted from this reconstruction except for this note.
 */

/* ---------------------------- bad() ---------------------------- */
/* FUN_00101219 */
static void bad(void)
{
    char *data = NULL;

    if (staticFive == 5) {
        /* 10-byte heap allocation */
        data = (char *)malloc(10 * sizeof(char));
        if (data == NULL) {
            exit(-1);
        }
    }

    {
        /* source stack buffer: 11 bytes of "AAAAAAAAAA" including the NUL */
        char source[11];
        memset(source, 0, sizeof(source));
        strncpy(source, "AAAAAAAAAA", 11);  /* fills all 11 bytes incl. terminator */

        /* VULNERABILITY: strlen(source)+1 == 11 bytes copied into a 10-byte buffer */
        memmove(data, source, (strlen(source) + 1) * sizeof(char));
        printLine(data);
        free(data);
    }
}

/* --------------------------- main() --------------------------- */
/* FUN_001012a6 */
int main(void)
{
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

/*
 * Independent C reconstruction of
 *   CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09
 *
 * Reconstructed from the stripped x86-64 ELF binary and Ghidra decompilation.
 * This is a Juliet-style "bad only" build: main() calls only the vulnerable
 * bad() path; no good()/goodG2B/goodB2G functions are present in the binary.
 *
 * VULNERABILITY (preserved intentionally, do NOT fix):
 *   bad() allocates 10 BYTES on the heap (malloc(10)) but then treats the
 *   allocation as an array of 10 ints and writes 10 int elements (40 bytes)
 *   into it via a loop. This is CWE-131 (incorrect buffer-size calculation:
 *   missing * sizeof(int)) leading to CWE-122 (heap-based buffer overflow).
 *
 * Function names below follow the inferred Juliet roles. The binary is
 * stripped, so these names are reconstructions of intent, not recovered
 * symbols.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ----------------------------- std_testcase_io helpers ----------------------------- */
/* Matched to FUN_001012e1 .. FUN_0010175e in the binary. */

static void printLine(const char *line)                 /* FUN_001012e1 */
{
    if (line != NULL) {
        puts(line);
    }
}

static void printWLine(const wchar_t *line)             /* FUN_00101303 */
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

static void printIntLine(int intNumber)                 /* FUN_00101334 */
{
    printf("%d\n", intNumber);
}

static void printShortLine(short shortNumber)           /* FUN_0010135b */
{
    printf("%hd\n", shortNumber);
}

static void printFloatLine(float floatNumber)           /* FUN_00101386 */
{
    printf("%f\n", (double)floatNumber);
}

static void printLongLine(long longNumber)              /* FUN_001013bd */
{
    printf("%ld\n", longNumber);
}

static void printLongLongLine(long long longLongNumber) /* FUN_001013e7 */
{
    /* Binary uses "%ld" with a 64-bit arg, identical codegen to printLongLine. */
    printf("%ld\n", (long)longLongNumber);
}

static void printSizeTLine(size_t sizeTNumber)          /* FUN_00101411 */
{
    printf("%zu\n", sizeTNumber);
}

static void printHexCharLine(char charHex)              /* FUN_0010143b */
{
    printf("%02x\n", charHex);
}

static void printWcharLine(wchar_t wideChar)            /* FUN_00101465 */
{
    /* Builds a 2-wchar NUL-terminated buffer on the stack and prints it. */
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

static void printUnsignedLine(unsigned unsignedNumber)  /* FUN_0010149b */
{
    printf("%u\n", unsignedNumber);
}

static void printHexUnsignedCharLine(unsigned char charHex) /* FUN_001014c2 */
{
    printf("%02x\n", charHex);
}

static void printDoubleLine(double doubleNumber)        /* FUN_001014ec */
{
    printf("%g\n", doubleNumber);
}

static void printStructLine(const int *intPointer)      /* FUN_00101519 */
{
    printf("%d -- %d\n", intPointer[0], intPointer[1]);
}

static void printBytesLine(const unsigned char *bytes, size_t numBytes) /* FUN_0010154b */
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* decodeHexChars: FUN_001015ad
 * Parses up to numBytes hex pairs from a narrow string into data[].
 * Stops when a non-hexdigit is seen (checks _ISxdigit == 0x1000 via ctype). */
static size_t decodeHexChars(char *data, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes) {
        int c;
        if ((((*__ctype_b_loc())[(unsigned char)hex[numWritten * 2]]) & 0x1000) == 0) {
            break;
        }
        if ((((*__ctype_b_loc())[(unsigned char)hex[numWritten * 2 + 1]]) & 0x1000) == 0) {
            break;
        }
        sscanf(&hex[numWritten * 2], "%2x", &c);
        data[numWritten] = (char)c;
        numWritten++;
    }
    return numWritten;
}

/* decodeHexWChars: FUN_0010168d (wide-char variant) */
static size_t decodeHexWChars(char *data, size_t numBytes, const wchar_t *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes) {
        int c;
        if (!iswxdigit(hex[numWritten * 2])) {
            break;
        }
        if (!iswxdigit(hex[numWritten * 2 + 1])) {
            break;
        }
        swscanf(&hex[numWritten * 2], L"%2x", &c);
        data[numWritten] = (char)c;
        numWritten++;
    }
    return numWritten;
}

static int globalReturnsTrue(void)        /* FUN_00101748 */
{
    return 1;
}

static int globalReturnsFalse(void)       /* FUN_00101753 */
{
    return 0;
}

static int globalReturnsTrueOrFalse(void) /* FUN_0010175e */
{
    return rand() % 2;
}

/* -------------------------------- vulnerable bad() -------------------------------- */
/* FUN_001011f9
 *
 * In the binary the "_09" control-flow structure (if(GLOBAL_CONST_TRUE)) is
 * fully constant-folded away by the optimizer, so only the vulnerable branch
 * remains. The source array is 10 zero-initialized ints on the stack; it is
 * copied element-by-element into a heap buffer that was sized for only 10
 * BYTES instead of 10 ints.
 */
static void CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09_bad(void)
{
    int *data;
    data = NULL;

    /* CWE-131: should be malloc(10 * sizeof(int)); allocates only 10 bytes. */
    data = (int *)malloc(10);
    if (data == NULL) {
        exit(-1);
    }

    {
        size_t i;
        int source[10] = { 0 }; /* 40 bytes of zeros on the stack */
        /* CWE-122: writes 10 ints (40 bytes) into a 10-byte heap buffer. */
        for (i = 0; i < 10; i++) {
            data[i] = source[i];
        }
        printIntLine(data[0]);
        free(data);
    }
}

/* ------------------------------------- main ------------------------------------- */
/* FUN_00101292 */
int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09_bad();
    printLine("Finished bad()");

    return 0;
}

/*
 * Silence "defined but not used" for helpers that are present in the binary
 * but not reached by the bad-only main(). They are retained to faithfully
 * represent the binary's application-defined function set.
 */
void _unused_refs(void)
{
    (void)printWLine; (void)printShortLine; (void)printFloatLine;
    (void)printLongLine; (void)printLongLongLine; (void)printSizeTLine;
    (void)printHexCharLine; (void)printWcharLine; (void)printUnsignedLine;
    (void)printHexUnsignedCharLine; (void)printDoubleLine; (void)printStructLine;
    (void)printBytesLine; (void)decodeHexChars; (void)decodeHexWChars;
    (void)globalReturnsTrue; (void)globalReturnsFalse; (void)globalReturnsTrueOrFalse;
}

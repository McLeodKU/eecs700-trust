/*
 * Reconstruction of:
 *   CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
 *
 * Source binary: stripped x86-64 PIE ELF (gcc).  Function names below are
 * inferred from behavior; the binary itself contained no symbols for the
 * application-defined functions (Ghidra named them FUN_<addr>).
 *
 * This is an independent, coherent C reconstruction based on the Ghidra
 * decompilation and the observable structure of the binary.  The core unsafe
 * operation (a stack buffer overflow via memmove into an undersized alloca
 * buffer) is PRESERVED intentionally and is NOT fixed.
 *
 * Build note: the overflow path, if executed, corrupts the stack.  Compile
 * for study only; do not run the bad() path outside an isolated environment.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

#ifdef _WIN32
#include <malloc.h>
#define ALLOCA _alloca
#else
#include <alloca.h>
#define ALLOCA alloca
#endif

/* Data structure recovered from bad(): two 4-byte integer fields (8 bytes).
 * The source buffer in bad() is an array of 100 of these (800 bytes), which
 * is memmove'd into a destination allocated for only 50 (400 bytes). */
typedef struct _twoIntsStruct {
    int intOne;
    int intTwo;
} twoIntsStruct;

/* ---- forward declarations of support (io.c-style) helpers ---- */
void printLine(const char *line);                 /* FUN_00101305 */
void printWLine(const wchar_t *line);             /* FUN_00101327 */
void printIntLine(int intNumber);                 /* FUN_00101358 */
void printShortLine(short shortNumber);           /* FUN_0010137f */
void printFloatLine(float floatNumber);           /* FUN_001013aa */
void printLongLine(long longNumber);              /* FUN_001013e1 */
void printLongLongLine(long long longLongNumber); /* FUN_0010140b */
void printSizeTLine(size_t sizeTNumber);          /* FUN_00101435 */
void printHexCharLine(char charHex);              /* FUN_0010145f */
void printWcharLine(wchar_t wideChar);            /* FUN_00101489 */
void printUnsignedLine(unsigned unsignedNumber);  /* FUN_001014bf */
void printHexByteLine(unsigned char byteHex);     /* FUN_001014e6 */
void printDoubleLine(double doubleNumber);        /* FUN_00101510 */
void printStructLine(const twoIntsStruct *structTwoIntsStruct); /* FUN_0010153d */
void printBytesLine(const unsigned char *bytes, size_t numBytes); /* FUN_0010156f */
size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex);       /* FUN_001015d1 */
size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex);   /* FUN_001016b1 */
int globalReturnsTrue(void);        /* FUN_0010176c */
int globalReturnsFalse(void);       /* FUN_00101777 */
int globalReturnsTrueOrFalse(void); /* FUN_00101782 */

/* =====================================================================
 * bad()  (FUN_001011d9)
 *
 * CWE-121 / CWE-805: memmove copies 100 structs (800 bytes) into a buffer
 * allocated (via alloca) for only 50 structs (400 bytes) -> stack overflow.
 * A second, larger "good-sized" buffer (100 structs) is also allocated but
 * is NOT used as the destination, matching the original testcase layout.
 * ===================================================================== */
static void bad(void)
{
    twoIntsStruct *data;
    twoIntsStruct *dataBadBuffer  = (twoIntsStruct *)ALLOCA(50  * sizeof(twoIntsStruct));
    twoIntsStruct *dataGoodBuffer = (twoIntsStruct *)ALLOCA(100 * sizeof(twoIntsStruct));
    (void)dataGoodBuffer; /* allocated but unused in the bad path */

    /* FLAW: point at the undersized (50-element) buffer */
    data = dataBadBuffer;
    {
        twoIntsStruct source[100];
        size_t i;
        /* zero-initialize all 100 source structs */
        for (i = 0; i < 100; i++) {
            source[i].intOne = 0;
            source[i].intTwo = 0;
        }
        /* POTENTIAL FLAW: copy 100 structs into a 50-struct destination */
        memmove(data, source, 100 * sizeof(twoIntsStruct));
        printStructLine(&data[0]);
    }
}

/* =====================================================================
 * main()  (FUN_001012b6)
 * Built with OMITGOOD: only bad() is invoked.
 * ===================================================================== */
int main(void)
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

/* ===================== support helper definitions ==================== */

void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

void printLongLongLine(long long longLongNumber)
{
    printf("%ld\n", (long)longLongNumber);
}

void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)
{
    printf("%02x\n", (unsigned)(int)charHex);
}

void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = L'\0';
    printf("%ls\n", s);
}

void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", (unsigned)byteHex);
}

void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

void printStructLine(const twoIntsStruct *structTwoIntsStruct)
{
    printf("%d -- %d\n",
           structTwoIntsStruct->intOne,
           structTwoIntsStruct->intTwo);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* Decode pairs of ASCII hex digits into bytes; stop at first non-hex. */
size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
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

/* Wide-char analogue of decodeHexChars. */
size_t decodeHexWChars(char *bytes, size_t numBytes, const wchar_t *hex)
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

int globalReturnsTrue(void)
{
    return 1;
}

int globalReturnsFalse(void)
{
    return 0;
}

int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/*
 * The binary also contains 18 byte-identical empty (do-nothing) functions at
 * 0x1017a0..0x101817.  Their original purpose could not be determined from the
 * stripped binary; they take no arguments and return nothing.  They are
 * reproduced here as empty stubs for completeness.  They are not referenced by
 * any reconstructed call path.
 */
void empty_stub_001017a0(void) {}
void empty_stub_001017a7(void) {}
void empty_stub_001017ae(void) {}
void empty_stub_001017b5(void) {}
void empty_stub_001017bc(void) {}
void empty_stub_001017c3(void) {}
void empty_stub_001017ca(void) {}
void empty_stub_001017d1(void) {}
void empty_stub_001017d8(void) {}
void empty_stub_001017df(void) {}
void empty_stub_001017e6(void) {}
void empty_stub_001017ed(void) {}
void empty_stub_001017f4(void) {}
void empty_stub_001017fb(void) {}
void empty_stub_00101802(void) {}
void empty_stub_00101809(void) {}
void empty_stub_00101810(void) {}
void empty_stub_00101817(void) {}

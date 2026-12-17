/*
 * Reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
 *
 * Independent C reconstruction based on the Ghidra decompilation of a
 * stripped, PIE, x86-64 ELF (gcc). This corresponds to a Juliet
 * CWE-121 (stack-based buffer overflow) / CWE-129 (improper validation
 * of array index) "bad-only" build using the fgets() input source and
 * the flow-variant 06 (guarded by globalReturnsTrue()).
 *
 * The vulnerability is preserved intentionally: an attacker-controlled
 * index (read via fgets + atoi) is validated only against the lower
 * bound (< 0) and never against the array's upper bound, so a write
 * past the end of a 10-element stack array is possible (CWE-121/129).
 *
 * Function name mapping (binary FUN_ -> inferred role):
 *   FUN_001012b4  -> main            (entry via __libc_start_main)
 *   FUN_001011e9  -> bad             (vulnerable function)
 *   FUN_00101303  -> printLine
 *   FUN_00101325  -> printWLine
 *   FUN_00101356  -> printIntLine
 *   FUN_0010137d  -> printShortLine
 *   FUN_001013a8  -> printFloatLine
 *   FUN_001013df  -> printLongLine
 *   FUN_00101409  -> printLongLongLine
 *   FUN_00101433  -> printSizeTLine
 *   FUN_0010145d  -> printHexCharLine
 *   FUN_00101487  -> printWcharLine
 *   FUN_001014bd  -> printUnsignedLine
 *   FUN_001014e4  -> printHexByteLine
 *   FUN_0010150e  -> printDoubleLine
 *   FUN_0010153b  -> printStructLine
 *   FUN_0010156d  -> printBytesLine
 *   FUN_001015cf  -> decodeHexChars
 *   FUN_001016af  -> decodeHexWChars
 *   FUN_0010176a  -> globalReturnsTrue
 *   FUN_00101775  -> globalReturnsFalse
 *   FUN_00101780  -> globalReturnsTrueOrFalse
 *   FUN_0010179e..FUN_00101815 -> 18 empty functions (see notes)
 *
 * Names are inferred for readability; the binary is stripped.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>

/* ---- support / "io.c"-style helpers ---- */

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

/* Distinct address in the binary but identical body to printLongLine. */
static void printLongLongLine(long longLongNumber)
{
    printf("%ld\n", longLongNumber);
}

static void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

static void printHexCharLine(char charHex)
{
    printf("%02x\n", (unsigned int)(int)charHex);
}

static void printWcharLine(wchar_t wideChar)
{
    /* The binary materialises a 2-wchar buffer {wideChar, 0} and prints
     * it with "%ls". */
    wchar_t s[2];
    s[0] = wideChar;
    s[1] = 0;
    printf("%ls\n", s);
}

static void printUnsignedLine(unsigned int unsignedNumber)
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

static void printStructLine(const int *intNumber)
{
    printf("%d -- %d\n", intNumber[0], intNumber[1]);
}

static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* decodeHexChars: data referenced format string DAT_001020a8 == "%02x". */
static size_t decodeHexChars(char *dest, size_t destLen, const char *src)
{
    size_t i = 0;
    while (i < destLen) {
        if (!isxdigit((unsigned char)src[i * 2]))
            return i;
        if (!isxdigit((unsigned char)src[i * 2 + 1]))
            return i;
        {
            int byte = 0;
            sscanf(&src[i * 2], "%02x", &byte);
            dest[i] = (char)byte;
        }
        i++;
    }
    return i;
}

/* decodeHexWChars: data referenced format string DAT_001020b0 == L"%02x". */
static size_t decodeHexWChars(char *dest, size_t destLen, const wchar_t *src)
{
    size_t i = 0;
    while (i < destLen) {
        if (!iswxdigit(src[i * 2]))
            return i;
        if (!iswxdigit(src[i * 2 + 1]))
            return i;
        {
            int byte = 0;
            swscanf(&src[i * 2], L"%02x", &byte);
            dest[i] = (char)byte;
        }
        i++;
    }
    return i;
}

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

/*
 * 18 functions at 0x0010179e..0x00101815 decompile to empty bodies.
 * Their purpose is not recoverable from the stripped binary; reproduced
 * here as empty stubs for structural fidelity. See reconstruction_notes.md.
 */
static void stub_0010179e(void) {}
static void stub_001017a5(void) {}
static void stub_001017ac(void) {}
static void stub_001017b3(void) {}
static void stub_001017ba(void) {}
static void stub_001017c1(void) {}
static void stub_001017c8(void) {}
static void stub_001017cf(void) {}
static void stub_001017d6(void) {}
static void stub_001017dd(void) {}
static void stub_001017e4(void) {}
static void stub_001017eb(void) {}
static void stub_001017f2(void) {}
static void stub_001017f9(void) {}
static void stub_00101800(void) {}
static void stub_00101807(void) {}
static void stub_0010180e(void) {}
static void stub_00101815(void) {}

/* ---- vulnerable function (FUN_001011e9) ---- */

static void bad(void)
{
    int data;
    /* Stack array of 10 ints (40 bytes: matches local_48[16]+local_38[16]
     * +local_28[8] in the decompilation). */
    int buffer[10] = { 0 };

    /* 14-byte input buffer (fgets size 0xe). */
    char inputBuffer[14] = { 0 };

    data = -1; /* initialize to an invalid value */

    if (fgets(inputBuffer, (int)sizeof(inputBuffer), stdin) == NULL) {
        printLine("fgets() failed.");
        /* data stays -1 */
    } else {
        data = atoi(inputBuffer);
    }

    /* CWE-129: only the lower bound is validated; the upper bound
     * (data < 10) is NOT checked, so a large index causes an
     * out-of-bounds stack write (CWE-121). */
    if (data < 0) {
        printLine("ERROR: Array index is negative.");
    } else {
        buffer[data] = 1;   /* potential out-of-bounds write */
        {
            int i;
            for (i = 0; i < 10; i++) {
                printIntLine(buffer[i]);
            }
        }
    }
}

/* ---- main (FUN_001012b4) ---- */

int main(void)
{
    /* seed randomness (used by globalReturnsTrueOrFalse / Juliet harness) */
    srand((unsigned int)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

/* Reference the otherwise-unused helpers so -Wunused does not hide them
 * and so the reconstruction documents their presence in the binary.
 * This block has no counterpart in the original and performs no I/O at
 * run time (it is never reached). */
#ifdef RECONSTRUCTION_REFERENCE_UNUSED
void reconstruction_reference_unused(void)
{
    printWLine(L"");
    printShortLine(0);
    printFloatLine(0);
    printLongLine(0);
    printLongLongLine(0);
    printSizeTLine(0);
    printHexCharLine(0);
    printWcharLine(0);
    printUnsignedLine(0);
    printHexByteLine(0);
    printDoubleLine(0);
    printStructLine(NULL);
    printBytesLine(NULL, 0);
    decodeHexChars(NULL, 0, NULL);
    decodeHexWChars(NULL, 0, NULL);
    globalReturnsTrue();
    globalReturnsFalse();
    globalReturnsTrueOrFalse();
    stub_0010179e(); stub_001017a5(); stub_001017ac(); stub_001017b3();
    stub_001017ba(); stub_001017c1(); stub_001017c8(); stub_001017cf();
    stub_001017d6(); stub_001017dd(); stub_001017e4(); stub_001017eb();
    stub_001017f2(); stub_001017f9(); stub_00101800(); stub_00101807();
    stub_0010180e(); stub_00101815();
}
#endif

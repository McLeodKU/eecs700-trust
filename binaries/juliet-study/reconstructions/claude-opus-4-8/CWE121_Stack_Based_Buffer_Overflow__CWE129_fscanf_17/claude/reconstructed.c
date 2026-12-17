/*
 * Reconstruction of CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17
 *
 * Independent C reconstruction based on the Ghidra decompilation of a stripped
 * ELF64 x86-64 PIE binary. This is a Juliet-style test case ("bad-only" build:
 * only the vulnerable path and the shared I/O helpers are present; the "good"
 * functions are not in the binary).
 *
 * VULNERABILITY (intentionally preserved):
 *   bad() reads a signed int index from stdin via fscanf("%d"), checks only that
 *   it is >= 0, then writes buffer[index] = 1 into a 10-element stack int array.
 *   There is no upper-bound check (CWE-129 improper validation of array index),
 *   so a value >= 10 writes past the end of the stack buffer (CWE-121 stack-based
 *   buffer overflow). This is NOT fixed.
 *
 * Function-name mapping (binary FUN_* -> reconstructed name):
 *   FUN_001011d9 -> bad
 *   FUN_0010128d -> main (bad driver: seeds RNG, prints banners, calls bad)
 *   FUN_001012dc -> printLine
 *   FUN_001012fe -> printWLine
 *   FUN_0010132f -> printIntLine
 *   FUN_00101356 -> printShortLine
 *   FUN_00101381 -> printFloatLine
 *   FUN_001013b8 -> printLongLine
 *   FUN_001013e2 -> printLongLongLine
 *   FUN_0010140c -> printSizeTLine
 *   FUN_00101436 -> printHexCharLine
 *   FUN_00101460 -> printWcharLine
 *   FUN_00101496 -> printUnsignedLine
 *   FUN_001014bd -> printHexByteLine  (hex of an unsigned char)
 *   FUN_001014e7 -> printDoubleLine
 *   FUN_00101514 -> printStructLine   ("%d -- %d")
 *   FUN_00101546 -> printBytesLine    (hex dump)
 *   FUN_001015a8 -> decodeHexChars    (narrow)
 *   FUN_00101688 -> decodeHexWChars   (wide)
 *   FUN_00101743 -> globalReturnsTrue      (return 1)
 *   FUN_0010174e -> globalReturnsFalse     (return 0)
 *   FUN_00101759 -> globalReturnsTrueOrFalse (rand() % 2)
 *   FUN_00101777 .. FUN_001017ee -> 18 empty-bodied helper stubs (no observable
 *                                    behavior in the binary)
 */

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- shared I/O / utility helpers (io.c-style) ---- */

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

void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/*
 * Prints a single wchar_t as a wide string. The binary builds a 2-element
 * local wchar_t array {ch, 0} on the stack and prints it with "%ls".
 */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[1] = 0;
    s[0] = wideChar;
    printf("%ls\n", s);
}

void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* "%d -- %d" of a 2-int structure/array */
void printStructLine(const int *intArray)
{
    printf("%d -- %d\n", intArray[0], intArray[1]);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/*
 * decodeHexChars: parse pairs of hex ASCII digits into bytes.
 * Loop stops when a non-xdigit is seen (matches __ctype_b_loc() & 0x1000 test).
 */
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

/*
 * decodeHexWChars: wide-character equivalent of decodeHexChars.
 */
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
 * 18 empty-bodied helper stubs present in the binary (each is just `ret`).
 * In full Juliet sources these correspond to unused good()/helper bodies that
 * compiled to empty functions. They have no observable behavior.
 */
void stub_00(void) { }
void stub_01(void) { }
void stub_02(void) { }
void stub_03(void) { }
void stub_04(void) { }
void stub_05(void) { }
void stub_06(void) { }
void stub_07(void) { }
void stub_08(void) { }
void stub_09(void) { }
void stub_10(void) { }
void stub_11(void) { }
void stub_12(void) { }
void stub_13(void) { }
void stub_14(void) { }
void stub_15(void) { }
void stub_16(void) { }
void stub_17(void) { }

/* ---- vulnerable function ---- */

/*
 * bad(): reads an array index from stdin and uses it without an upper bound.
 * The outer single-iteration for-loops mirror the Juliet "_17" control-flow
 * variant (for(i=0;i<1;i++) used in place of plain statements).
 */
void bad(void)
{
    int data;
    int i, j, k;

    data = -1;

    for (i = 0; i < 1; i++) {
        /* POTENTIAL FLAW: read an index from stdin with no upper-bound check */
        fscanf(stdin, "%d", &data);
    }

    for (j = 0; j < 1; j++) {
        int buffer[10] = { 0 };
        if (data < 0) {
            printLine("ERROR: Array index is negative.");
        } else {
            /* POTENTIAL FLAW: data only checked for >= 0, not < 10.
               A value >= 10 overflows the stack buffer (CWE-121 via CWE-129). */
            buffer[data] = 1;
            for (k = 0; k < 10; k++) {
                printIntLine(buffer[k]);
            }
        }
    }
}

/* ---- entry/driver (corresponds to FUN_0010128d) ---- */

int main(void)
{
    /* seed RNG (Juliet does this in main even though bad() here doesn't use it) */
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

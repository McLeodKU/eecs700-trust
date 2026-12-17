/*
 * Reconstruction of CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04
 *
 * Source binary: stripped ELF64 x86-64 PIE, gcc-built, "bad-only" build
 * (main() calls only bad()).
 *
 * This is an independent, coherent C reconstruction inferred from the Ghidra
 * decompilation and the binary. It is NOT a copy of the decompiler output.
 * The stack-based buffer overflow (CWE-121) is preserved intentionally.
 *
 * Function-name mapping (binary -> reconstruction):
 *   FUN_001011e9 -> bad                 (the vulnerable function)
 *   FUN_00101293 -> main
 *   FUN_001012e2 -> printLine
 *   FUN_00101304 -> printWLine
 *   FUN_00101335 -> printIntLine
 *   FUN_0010135c -> printShortLine
 *   FUN_00101387 -> printFloatLine
 *   FUN_001013be -> printLongLine
 *   FUN_001013e8 -> printLongLongLine
 *   FUN_00101412 -> printSizeTLine
 *   FUN_0010143c -> printHexCharLine
 *   FUN_00101466 -> printWcharLine
 *   FUN_0010149c -> printUnsignedLine
 *   FUN_001014c3 -> printHexUnsignedCharLine
 *   FUN_001014ed -> printDoubleLine
 *   FUN_0010151a -> printStructLine
 *   FUN_0010154c -> printBytesLine
 *   FUN_001015ae -> decodeHexChars
 *   FUN_0010168e -> decodeHexWChars
 *   FUN_00101749 -> globalReturnsTrue        (returns 1)
 *   FUN_00101754 -> globalReturnsFalse       (returns 0)
 *   FUN_0010175f -> globalReturnsTrueOrFalse (rand() % 2)
 *   FUN_0010177d .. FUN_001017f4 -> 18 empty void stubs (see notes)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>

/* ---- io.c-style support functions (observed in binary) ---- */

void printLine(const char *line)              /* FUN_001012e2 */
{
    if (line != NULL) {
        puts(line);
    }
}

void printWLine(const wchar_t *line)          /* FUN_00101304 */
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

void printIntLine(int intNumber)              /* FUN_00101335 */
{
    printf("%d\n", intNumber);
}

void printShortLine(short shortNumber)        /* FUN_0010135c */
{
    printf("%hd\n", shortNumber);
}

void printFloatLine(float floatNumber)        /* FUN_00101387 */
{
    printf("%f\n", floatNumber);
}

void printLongLine(long longNumber)           /* FUN_001013be */
{
    printf("%ld\n", longNumber);
}

void printLongLongLine(long long longLongNumber)  /* FUN_001013e8 */
{
    /* binary uses "%ld" with a 64-bit argument, matching long long on LP64 */
    printf("%ld\n", longLongNumber);
}

void printSizeTLine(size_t sizeTNumber)       /* FUN_00101412 */
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)           /* FUN_0010143c */
{
    printf("%02x\n", charHex);
}

void printWcharLine(wchar_t wideChar)         /* FUN_00101466 */
{
    /* build a 2-element wchar_t string {wideChar, L'\0'} then print it */
    wchar_t s[2];
    s[1] = 0;
    s[0] = wideChar;
    printf("%ls\n", s);
}

void printUnsignedLine(unsigned unsignedNumber)  /* FUN_0010149c */
{
    printf("%u\n", unsignedNumber);
}

void printHexUnsignedCharLine(unsigned char charHex)  /* FUN_001014c3 */
{
    printf("%02x\n", charHex);
}

void printDoubleLine(double doubleNumber)     /* FUN_001014ed */
{
    printf("%g\n", doubleNumber);
}

void printStructLine(const int *intVector)    /* FUN_0010151a */
{
    printf("%d -- %d\n", intVector[0], intVector[1]);
}

void printBytesLine(const unsigned char *bytes, size_t numBytes)  /* FUN_0010154c */
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* decodeHexChars: FUN_001015ae. data[i] filled from hex pairs in hex[] while
 * both nibble characters are hex digits (_ISxdigit == 0x1000). */
size_t decodeHexChars(char *data, size_t dataLen, const char *hex)  /* FUN_001015ae */
{
    size_t i;
    for (i = 0; i < dataLen; i++) {
        if (!isxdigit((unsigned char)hex[2 * i]))
            break;
        if (!isxdigit((unsigned char)hex[2 * i + 1]))
            return i;
        sscanf(&hex[2 * i], "%02x", (unsigned int *)&data[i]);
    }
    return i;
}

/* decodeHexWChars: FUN_0010168e, wide-char variant. */
size_t decodeHexWChars(char *data, size_t dataLen, const wchar_t *hex)  /* FUN_0010168e */
{
    size_t i;
    for (i = 0; i < dataLen; i++) {
        if (!iswxdigit(hex[2 * i]))
            break;
        if (!iswxdigit(hex[2 * i + 1]))
            return i;
        swscanf(&hex[2 * i], L"%02x", (unsigned int *)&data[i]);
    }
    return i;
}

int globalReturnsTrue(void)         /* FUN_00101749 */
{
    return 1;
}

int globalReturnsFalse(void)        /* FUN_00101754 */
{
    return 0;
}

int globalReturnsTrueOrFalse(void)  /* FUN_0010175f */
{
    return rand() % 2;
}

/* ---- 18 empty void() stubs (FUN_0010177d .. FUN_001017f4) ----
 * Each is a 7-byte function whose body is just "return;". Their original
 * identities are not recoverable from the stripped binary; they are most
 * likely additional io.c helpers / 5th-order pointer sinks whose bodies were
 * empty or optimized away. Reproduced here as empty stubs for completeness. */
void stub_0010177d(void) { }
void stub_00101784(void) { }
void stub_0010178b(void) { }
void stub_00101792(void) { }
void stub_00101799(void) { }
void stub_001017a0(void) { }
void stub_001017a7(void) { }
void stub_001017ae(void) { }
void stub_001017b5(void) { }
void stub_001017bc(void) { }
void stub_001017c3(void) { }
void stub_001017ca(void) { }
void stub_001017d1(void) { }
void stub_001017d8(void) { }
void stub_001017df(void) { }
void stub_001017e6(void) { }
void stub_001017ed(void) { }
void stub_001017f4(void) { }

/* ---- Vulnerable function: bad() (FUN_001011e9) ----
 *
 * Reproduces the CWE-121 stack buffer overflow:
 *   - data points to a 100-byte stack buffer filled with 99 'A' + NUL.
 *   - dest is a 50-byte stack buffer.
 *   - strcpy(dest, data) writes 100 bytes into the 50-byte buffer -> overflow.
 */
void bad(void)
{
    char *data;
    char dataBuffer[100];
    data = dataBuffer;
    memset(data, 'A', 100 - 1);
    data[100 - 1] = '\0';
    {
        char dest[50] = "";
        strcpy(dest, data);  /* FLAW: 100 bytes copied into 50-byte buffer */
        printLine(data);
    }
}

int main(void)   /* FUN_00101293 */
{
    srand((unsigned)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

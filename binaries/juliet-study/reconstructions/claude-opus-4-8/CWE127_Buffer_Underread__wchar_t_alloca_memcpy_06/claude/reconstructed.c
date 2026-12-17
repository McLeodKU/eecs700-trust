/*
 * Independent C reconstruction of:
 *   CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06
 *
 * Source: Juliet-style CWE-127 (Buffer Under-read) test case, x86-64, stripped,
 * reconstructed from the binary + Ghidra decompilation. Binary is a "bad-only"
 * build: the entry driver (reconstructed as main) calls only the vulnerable
 * function. Function names below are INFERRED from behavior (the binary is
 * stripped); see reconstruction_notes.md. The intentional vulnerability is
 * preserved exactly and is NOT fixed.
 *
 * Mapping to Ghidra FUN_ addresses:
 *   bad()                   = FUN_001011e9
 *   main()                  = FUN_001012ba
 *   printLine()             = FUN_00101309
 *   printWLine()            = FUN_0010132b
 *   printIntLine()          = FUN_0010135c
 *   printShortLine()        = FUN_00101383
 *   printFloatLine()        = FUN_001013ae
 *   printLongLine()         = FUN_001013e5
 *   printLongLongLine()     = FUN_0010140f
 *   printSizeTLine()        = FUN_00101439
 *   printHexCharLine()      = FUN_00101463   (signed char)
 *   printWcharLine()        = FUN_0010148d
 *   printUnsignedLine()     = FUN_001014c3
 *   printHexByteLine()      = FUN_001014ea   (unsigned char)
 *   printDoubleLine()       = FUN_00101514
 *   printStructLine()       = FUN_00101541
 *   printBytesHexLine()     = FUN_00101573
 *   decodeHexChars()        = FUN_001015d5
 *   decodeHexWChars()       = FUN_001016b5
 *   globalReturnsTrue()     = FUN_00101770
 *   globalReturnsFalse()    = FUN_0010177b
 *   globalReturnsTrueOrFalse() = FUN_00101786
 *   empty0()..empty17()     = FUN_001017a4 .. FUN_0010181b (18 empty bodies)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <time.h>
#include <alloca.h>

/* ---------- std_testcase helper functions (io.c equivalents) ---------- */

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
    /* binary uses the "%ld" conversion here, matching FUN_0010140f */
    printf("%ld\n", longLongIntNumber);
}

void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

void printWcharLine(wchar_t wcharHex)
{
    /* Local copy with a trailing NUL, printed via "%ls" (FUN_0010148d) */
    wchar_t wcharString[2];
    wcharString[0] = wcharHex;
    wcharString[1] = L'\0';
    printf("%ls\n", wcharString);
}

void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

void printHexByteLine(unsigned char hexByte)
{
    printf("%02x\n", hexByte);
}

void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

void printStructLine(const int *intArray)
{
    printf("%d -- %d\n", intArray[0], intArray[1]);
}

void printBytesHexLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* Decode pairs of hex ASCII characters into bytes; stops at first non-hex. */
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

/* Wide-char variant of decodeHexChars. */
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

int globalReturnsTrue(void)        { return 1; }
int globalReturnsFalse(void)       { return 0; }
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/*
 * 18 functions compiled with empty bodies (push rbp;mov rbp,rsp;nop;pop rbp;ret).
 * Their original names are not recoverable from the stripped binary; they are
 * most likely unused "goodXXX"/sink helper stubs left in this bad-only build.
 */
void empty0(void)  { }
void empty1(void)  { }
void empty2(void)  { }
void empty3(void)  { }
void empty4(void)  { }
void empty5(void)  { }
void empty6(void)  { }
void empty7(void)  { }
void empty8(void)  { }
void empty9(void)  { }
void empty10(void) { }
void empty11(void) { }
void empty12(void) { }
void empty13(void) { }
void empty14(void) { }
void empty15(void) { }
void empty16(void) { }
void empty17(void) { }

/* ---------- Vulnerable function (CWE-127 Buffer Under-read) ---------- */
/*
 * FUN_001011e9. A 100-element wchar_t source buffer is allocated with alloca()
 * and filled ('A' * 99 + NUL). Under an always-true compile-time guard the
 * source pointer is moved 8 wchar_t BEFORE the start of the allocation, then
 * 100 wchar_t (400 bytes) are memcpy'd from that under-flowed pointer into a
 * destination buffer. The memcpy reads 8 wchar_t from before the source
 * buffer => out-of-bounds read (buffer under-read). Preserved intentionally.
 */
static void bad(void)
{
    wchar_t *data;
    wchar_t dataBadBuffer[100];      /* alloca'd source in the binary */
    wchar_t dataGoodBuffer[100];     /* destination (FUN local_1a8)   */

    /* In the binary the source is an alloca(100 * sizeof(wchar_t)) region;
     * alloca is used here to mirror the original storage class. */
    data = (wchar_t *)alloca(100 * sizeof(wchar_t));

    wmemset(data, L'A', 99);
    data[99] = L'\0';

    /* Compile-time-true guard (binary: MOV EAX,5; CMP EAX,5; JNZ ...) */
    if (5 == 5) {
        /* FLAW: move source pointer 8 wchar_t before the allocated buffer */
        data -= 8;
    }

    {
        wchar_t *dest = dataGoodBuffer;
        wmemset(dest, L'C', 99);
        /* copy 100 wchar_t (400 bytes) from the under-flowed source pointer */
        memcpy(dest, data, 100 * sizeof(wchar_t));
        printWLine(dest);
    }

    (void)dataBadBuffer;
}

/* ---------- Program entry / driver (FUN_001012ba) ---------- */
int main(void)
{
    /* seed randomness for globalReturnsTrueOrFalse(), as in the binary */
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

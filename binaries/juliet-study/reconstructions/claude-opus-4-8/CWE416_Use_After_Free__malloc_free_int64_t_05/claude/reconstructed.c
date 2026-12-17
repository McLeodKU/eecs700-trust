/*
 * Independent C reconstruction of:
 *   CWE416_Use_After_Free__malloc_free_int64_t_05
 *
 * Source form: ELF 64-bit x86-64 PIE, stripped, gcc.
 * This is a "bad-only" build: only the vulnerable path and the Juliet
 * I/O/support helpers are present. No good()/goodG2B/goodB2G functions
 * exist in the binary.
 *
 * The reconstruction is based on the binary and Ghidra's decompilation.
 * It intentionally PRESERVES the use-after-free defect; nothing is fixed.
 *
 * Function-name mapping (binary FUN_ address -> reconstructed name):
 *   FUN_0010128a  -> main
 *   FUN_001011f9  -> bad
 *   FUN_001012d9  -> printLine
 *   FUN_001012fb  -> printWLine
 *   FUN_0010132c  -> printIntLine
 *   FUN_00101353  -> printShortLine
 *   FUN_0010137e  -> printFloatLine
 *   FUN_001013b5  -> printLongLine
 *   FUN_001013df  -> printLongLongLine   (called by bad)
 *   FUN_00101409  -> printSizeTLine
 *   FUN_00101433  -> printHexCharLine
 *   FUN_0010145d  -> printWcharLine
 *   FUN_00101493  -> printUnsignedLine
 *   FUN_001014ba  -> printHexByteLine
 *   FUN_001014e4  -> printDoubleLine
 *   FUN_00101511  -> printStructLine
 *   FUN_00101543  -> printBytesLine
 *   FUN_001015a5  -> decodeHexChars
 *   FUN_00101685  -> decodeHexWChars
 *   FUN_00101740  -> globalReturnsTrue
 *   FUN_0010174b  -> globalReturnsFalse
 *   FUN_00101756  -> globalReturnsTrueOrFalse
 *
 * The global int at 0x00104078 (read as `!= 0` twice by bad) holds the
 * value 1 in the binary. It is reconstructed as `globalTrueCondition`.
 * Compiler/CRT glue (_start, _DT_INIT, _DT_FINI, register/deregister
 * tm clones, __do_global_dtors_aux, frame_dummy) and the 18 empty 7-byte
 * stub entries are not application source and are omitted; see notes.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>
#include <stdint.h>

/*
 * Global gate read by bad(). In the binary this is a writable .data int
 * equal to 1, tested with `!= 0`. Declared non-const so, as in the binary,
 * both guarded regions execute.
 */
int globalTrueCondition = 1;

/* ---- Juliet I/O / support helpers (from testcasesupport) ---- */

/* FUN_001012d9 */
void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_001012fb */
void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_0010132c */
void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_00101353 */
void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_0010137e */
void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_001013b5 */
void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_001013df : prints a 64-bit value with "%ld"; used by bad() */
void printLongLongLine(int64_t longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_00101409 */
void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_00101433 */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_0010145d : builds a 1-wide-char string on the stack and prints it */
void printWcharLine(wchar_t charHex)
{
    wchar_t s[2];
    s[0] = charHex;
    s[1] = 0;
    printf("%ls\n", s);
}

/* FUN_00101493 */
void printUnsignedLine(unsigned int unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_001014ba */
void printHexByteLine(unsigned char hexByte)
{
    printf("%02x\n", hexByte);
}

/* FUN_001014e4 */
void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_00101511 */
void printStructLine(const int *intArray)
{
    printf("%d -- %d\n", intArray[0], intArray[1]);
}

/* FUN_00101543 */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/*
 * FUN_001015a5 : decode pairs of hex ASCII characters into bytes.
 * Stops at the first non-hex-digit (using the __ctype isxdigit bit, 0x1000).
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
 * FUN_00101685 : wide-char counterpart of decodeHexChars.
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

/* FUN_00101740 */
int globalReturnsTrue(void)
{
    return 1;
}

/* FUN_0010174b */
int globalReturnsFalse(void)
{
    return 0;
}

/* FUN_00101756 */
int globalReturnsTrueOrFalse(void)
{
    return rand() % 2;
}

/* ---- Vulnerable code ---- */

/*
 * FUN_001011f9 : bad()
 *
 * Allocates an array of 100 int64_t (malloc(800)), initialises every
 * element to 5, frees the block, and then --- after the free --- reads
 * data[0] and passes it to printLongLongLine. This is the CWE-416
 * use-after-free. Both regions are gated on the same global flag
 * (globalTrueCondition != 0), which is 1 in the binary, so both run.
 */
void bad(void)
{
    int64_t *data = NULL;

    if (globalTrueCondition != 0) {
        size_t i;
        data = (int64_t *)malloc(100 * sizeof(int64_t)); /* 800 bytes */
        if (data == NULL) {
            exit(-1);
        }
        for (i = 0; i < 100; i++) {
            data[i] = 5;
        }
        free(data);
    }

    if (globalTrueCondition != 0) {
        /* USE AFTER FREE: data was freed above */
        printLongLongLine(data[0]);
    }
}

/* FUN_0010128a : program main */
int main(void)
{
    srand((unsigned int)time(NULL));
    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");
    return 0;
}

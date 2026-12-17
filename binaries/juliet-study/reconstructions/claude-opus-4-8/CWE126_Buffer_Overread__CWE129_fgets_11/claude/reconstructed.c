/*
 * Claude reconstruction of binary: CWE126_Buffer_Overread__CWE129_fgets_11
 *
 * Target: CWE-126 Buffer Over-read, reached via CWE-129 improper validation
 *         of an array index. Index is obtained from stdin via fgets()+atoi().
 *
 * This is a "bad-only" build: the program's main() calls only bad().
 * The goodG2B/goodB2G variants are not present in the binary.
 *
 * Reconstructed from Ghidra decompilation + binary analysis. Function names
 * below are inferred from behavior; the binary is stripped (FUN_* in Ghidra).
 * The defect (unchecked upper bound on the array index) is preserved.
 *
 * Architecture: x86-64 ELF PIE, compiled with gcc (-O0, frame pointers).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>

/* ---- io.c support: control-flow helpers (globalReturns*) ---- */

/* FUN_00101752 : always returns 1 */
static int globalReturnsTrue(void)       { return 1; }
/* FUN_0010175d : always returns 0 (defined, unused in bad-only path) */
static int globalReturnsFalse(void)      { return 0; }
/* FUN_00101768 : rand()%2 (defined, unused in bad-only path) */
static int globalReturnsTrueOrFalse(void){ return rand() % 2; }

/* ---- io.c support: print helpers ---- */

/* FUN_001012eb */
static void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_0010130d : wide-char line */
static void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_0010133e */
static void printIntLine(int n)          { printf("%d\n", n); }
/* FUN_00101365 */
static void printShortLine(short n)      { printf("%hd\n", n); }
/* FUN_00101390 */
static void printFloatLine(float n)      { printf("%f\n", (double)n); }
/* FUN_001013c7 */
static void printLongLine(long n)        { printf("%ld\n", n); }
/* FUN_001013f1 : same %ld format as printLongLine (long long on this ABI) */
static void printLongLongLine(long long n) { printf("%ld\n", (long)n); }
/* FUN_0010141b */
static void printSizeTLine(size_t n)     { printf("%zu\n", n); }
/* FUN_00101445 : signed char printed as 2-digit hex */
static void printHexCharLine(char c)     { printf("%02x\n", (unsigned int)(int)c); }

/* FUN_0010146f : prints a single wchar built on the stack, NUL terminated */
static void printWcharLine(wchar_t c)
{
    wchar_t buf[2];
    buf[0] = c;
    buf[1] = 0;
    printf("%ls\n", buf);
}

/* FUN_001014a5 */
static void printUnsignedLine(unsigned int n) { printf("%u\n", n); }
/* FUN_001014cc : unsigned char as 2-digit hex */
static void printHexByteLine(unsigned char b) { printf("%02x\n", b); }
/* FUN_001014f6 */
static void printDoubleLine(double d)    { printf("%g\n", d); }

/* FUN_00101523 : prints two ints from a {int,int} struct */
struct _twoIntsStruct { int intOne; int intTwo; };
static void printStructLine(const struct _twoIntsStruct *s)
{
    printf("%d -- %d\n", s->intOne, s->intTwo);
}

/* FUN_00101555 : print a byte buffer as hex, no separators */
static void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_001015b7 : decode pairs of ASCII hex chars into bytes.
 * Returns number of bytes produced. Reads source as char[]. */
static size_t decodeHexChars(char *dest, size_t numBytes, const char *src)
{
    size_t i = 0;
    while (i < numBytes) {
        if (!isxdigit((unsigned char)src[i * 2]))
            break;
        if (!isxdigit((unsigned char)src[i * 2 + 1]))
            return i;
        {
            int value;
            sscanf(&src[i * 2], "%02x", &value);
            dest[i] = (char)value;
        }
        i++;
    }
    return i;
}

/* FUN_00101697 : decode pairs of wide hex chars into bytes. */
static size_t decodeHexWChars(char *dest, size_t numBytes, const wchar_t *src)
{
    size_t i = 0;
    while (i < numBytes) {
        if (!iswxdigit(src[i * 2]))
            break;
        if (!iswxdigit(src[i * 2 + 1]))
            return i;
        {
            int value;
            swscanf(&src[i * 2], L"%02x", &value);
            dest[i] = (char)value;
        }
        i++;
    }
    return i;
}

/* ---- Juliet testcase ---- */

/*
 * FUN_001011e9 : CWE126_Buffer_Overread__CWE129_fgets_11_bad()
 *
 * Reads a line from stdin, converts to int with atoi() to obtain an array
 * index, then uses it to index a 10-element int array that is read back and
 * printed. Only the lower bound (>= 0) is validated; the upper bound is NOT
 * checked, so an index >= 10 causes an out-of-bounds stack read (CWE-126).
 *
 * The two if(staticReturnsTrue()) guards reproduce the Juliet "_11" flow
 * variant, where a function that always returns true gates source and sink.
 */
void CWE126_Buffer_Overread__CWE129_fgets_11_bad(void)
{
    int data;
    data = -1;

    if (globalReturnsTrue()) {
        char inputBuffer[14] = { 0 };   /* local_1a[14] in Ghidra */
        if (fgets(inputBuffer, (int)sizeof(inputBuffer), stdin) != NULL) {
            /* Convert to int. If the value obtained is negative, later
             * handling rejects it; no upper-bound check is performed. */
            data = atoi(inputBuffer);
        } else {
            printLine("fgets() failed.");
        }
    }

    if (globalReturnsTrue()) {
        int buffer[10] = { 0 };         /* local_48/local_38/local_28 = 40 bytes */
        if (data < 0) {
            printLine("ERROR: Array index is negative");
        } else {
            /* POTENTIAL FLAW: no check that data < 10 -> out-of-bounds read */
            printIntLine(buffer[data]);
        }
    }
}

/* FUN_0010129c : main() */
int main(void)
{
    srand((unsigned int)time(NULL));

    printLine("Calling bad()...");
    CWE126_Buffer_Overread__CWE129_fgets_11_bad();
    printLine("Finished bad()");

    return 0;
}

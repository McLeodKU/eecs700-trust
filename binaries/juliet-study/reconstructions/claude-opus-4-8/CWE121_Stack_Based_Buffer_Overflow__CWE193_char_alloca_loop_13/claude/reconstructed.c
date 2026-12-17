/*
 * Claude reconstruction of:
 *   CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
 *
 * Independent C reconstruction based on the Ghidra decompilation and
 * disassembly of the stripped x86-64 PIE binary.  This is NOT a copy of
 * Ghidra output; it is a coherent C program that reproduces the observed
 * control flow, data flow and (unsafe) memory behavior.
 *
 * The binary is a Juliet test case that was compiled together with the
 * Juliet support file io.c.  The decompiled functions fall into three
 * groups:
 *   1. The vulnerable test case:  bad()  (FUN_001011d9) and its driver
 *      main() (FUN_001012cf).
 *   2. The Juliet io.c helper library (printLine, printIntLine, ...,
 *      decodeHexChars, globalReturnsTrue, ...).
 *   3. C-runtime scaffolding (_init/_fini, frame_dummy, register_tm_clones,
 *      __do_global_dtors_aux, _start) which is emitted by the toolchain and
 *      is reproduced here only descriptively (see notes).
 *
 * The vulnerability (CWE-121 / CWE-193 off-by-one) is PRESERVED intentionally.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <alloca.h>

/* ---- Juliet-style allocation macro (matches the gcc alloca prologue) ---- */
#define ALLOCA alloca

/*
 * In the "_13" Juliet flow variant the dead/live code is selected with a
 * statically-initialized global that is compared against 5.  The binary
 * reads a 4-byte global (at 0x00102090) and branches on (value == 5).  The
 * value is 5, so the "bad" branch is always taken.  We model it faithfully.
 */
static int staticFive = 5;   /* compared against 5 in bad() */

/* ------------------------------------------------------------------ */
/* io.c helper functions                                              */
/* ------------------------------------------------------------------ */

/* FUN_0010131e */
void printLine(const char *line)
{
    if (line != NULL) {
        puts(line);
    }
}

/* FUN_00101340 */
void printWLine(const wchar_t *line)
{
    if (line != NULL) {
        wprintf(L"%ls\n", line);
    }
}

/* FUN_00101371 */
void printIntLine(int intNumber)
{
    printf("%d\n", intNumber);
}

/* FUN_00101398 */
void printShortLine(short shortNumber)
{
    printf("%hd\n", shortNumber);
}

/* FUN_001013c3 */
void printFloatLine(float floatNumber)
{
    printf("%f\n", (double)floatNumber);
}

/* FUN_001013fa */
void printLongLine(long longNumber)
{
    printf("%ld\n", longNumber);
}

/* FUN_00101424 */
void printLongLongLine(long long longLongIntNumber)
{
    printf("%ld\n", (long)longLongIntNumber);
}

/* FUN_0010144e */
void printSizeTLine(size_t sizeTNumber)
{
    printf("%zu\n", sizeTNumber);
}

/* FUN_00101478 */
void printHexCharLine(char charHex)
{
    printf("%02x\n", charHex);
}

/* FUN_001014a2 */
void printWcharLine(wchar_t wideChar)
{
    wchar_t s[2];
    s[1] = 0;
    s[0] = wideChar;
    printf("%ls\n", s);
}

/* FUN_001014d8 */
void printUnsignedLine(unsigned unsignedNumber)
{
    printf("%u\n", unsignedNumber);
}

/* FUN_001014ff */
void printHexByteLine(unsigned char byteHex)
{
    printf("%02x\n", byteHex);
}

/* FUN_00101529 */
void printDoubleLine(double doubleNumber)
{
    printf("%g\n", doubleNumber);
}

/* FUN_00101556 */
void printStructLine(const unsigned int *pStruct)
{
    printf("%d -- %d\n", pStruct[0], pStruct[1]);
}

/* FUN_00101588 : print 'len' bytes as hex, then newline */
void printBytesLine(const unsigned char *bytes, size_t numBytes)
{
    size_t i;
    for (i = 0; i < numBytes; i++) {
        printf("%02x", bytes[i]);
    }
    puts("");
}

/* FUN_001015ea : decodeHexChars (narrow) */
size_t decodeHexChars(char *bytes, size_t numBytes, const char *hex)
{
    size_t numWritten = 0;
    while (numWritten < numBytes &&
           isxdigit((unsigned char)hex[numWritten * 2]) &&
           isxdigit((unsigned char)hex[numWritten * 2 + 1])) {
        /* note: the binary uses &DAT_0010206c == "%02x" as the format */
        int byte;
        sscanf(&hex[numWritten * 2], "%02x", &byte);
        bytes[numWritten] = (char)byte;
        numWritten++;
    }
    return numWritten;
}

/* FUN_001016ca : decodeHexWChars (wide) */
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

/* FUN_00101785 */
int globalReturnsTrue(void)  { return 1; }
/* FUN_00101790 */
int globalReturnsFalse(void) { return 0; }
/* FUN_0010179b */
int globalReturnsTrueOrFalse(void) { return rand() % 2; }

/*
 * FUN_001017b9 .. FUN_00101830 : eighteen distinct 7-byte functions whose
 * bodies are a bare `return;` (no observable effect).  They correspond to
 * empty/placeholder io.c-style stubs retained in the stripped binary.  They
 * are reproduced as empty functions; their original names are unknown.
 */
void stub_001017b9(void) {}
void stub_001017c0(void) {}
void stub_001017c7(void) {}
void stub_001017ce(void) {}
void stub_001017d5(void) {}
void stub_001017dc(void) {}
void stub_001017e3(void) {}
void stub_001017ea(void) {}
void stub_001017f1(void) {}
void stub_001017f8(void) {}
void stub_001017ff(void) {}
void stub_00101806(void) {}
void stub_0010180d(void) {}
void stub_00101814(void) {}
void stub_0010181b(void) {}
void stub_00101822(void) {}
void stub_00101829(void) {}
void stub_00101830(void) {}

/* ------------------------------------------------------------------ */
/* Vulnerable test case : FUN_001011d9 (bad)                          */
/* ------------------------------------------------------------------ */
/*
 * Reconstructed from both the decompiled C and the disassembly.
 *
 * The disassembly performs TWO alloca allocations:
 *   dataBadBuffer  = ALLOCA(10)      (bad  branch; size argument 10)
 *   dataGoodBuffer = ALLOCA(10 + 1)  (good branch; one byte larger)
 *
 * A source string "AAAAAAAAAA" (10 'A' + NUL = 11 bytes) is copied into the
 * selected buffer using a loop bounded by strlen(source)+1, i.e. 11 iterations.
 * When data == dataBadBuffer (size 10), writing indices 0..10 writes 11 bytes
 * into a 10-byte buffer => a one-byte stack buffer overflow (CWE-193).
 */
void bad(void)
{
    char *data;
    char *dataBadBuffer  = (char *)ALLOCA(10 * sizeof(char));
    char *dataGoodBuffer = (char *)ALLOCA((10 + 1) * sizeof(char));

    if (staticFive == 5) {
        data = dataBadBuffer;   /* buffer of size 10 (too small by one) */
        data[0] = '\0';         /* observed: first byte cleared */
    } else {
        /* unreachable in this binary; kept for structural fidelity */
        data = dataGoodBuffer;
        data[0] = '\0';
    }
    {
        char source[10 + 1] = "AAAAAAAAAA"; /* 10 'A' characters + NUL */
        size_t i;
        size_t sourceLen = strlen(source);  /* == 10 */
        /* off-by-one: copies sourceLen+1 (=11) bytes into a 10-byte buffer */
        for (i = 0; i < sourceLen + 1; i++) {
            data[i] = source[i];
        }
        printLine(data);
    }
}

/* ------------------------------------------------------------------ */
/* Driver : FUN_001012cf (main)                                       */
/* ------------------------------------------------------------------ */
int main(void)
{
    /* seed the PRNG as the original does */
    srand((unsigned)time(NULL));

    printLine("Calling bad()...");
    bad();
    printLine("Finished bad()");

    return 0;
}

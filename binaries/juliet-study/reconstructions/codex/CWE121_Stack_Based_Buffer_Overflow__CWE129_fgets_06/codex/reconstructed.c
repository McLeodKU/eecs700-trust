#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>
#include <wctype.h>

static void print_message(const char *s) { if (s != NULL) puts(s); }
static void bad(void) {
    int index = -1;
    char input[14] = {0};
    int array[10] = {0};
    if (fgets(input, sizeof(input), stdin) == NULL) print_message("fgets() failed.");
    else index = atoi(input);
    if (index < 0) print_message("ERROR: Array index is negative.");
    else {
        /* Deliberately preserve the binary's unchecked index write. */
        array[index] = 1;
        for (int i = 0; i < 10; ++i) printf("%d\n", array[i]);
    }
}
static int program_main(void) {
    srand((unsigned)time(NULL));
    print_message("Calling bad()...");
    bad();
    print_message("Finished bad()");
    return 0;
}

/* Recovered formatting helpers and conversion routines retained by the binary. */
static void FUN_00101325(long p) { if (p) wprintf(L"%ls\n", (wchar_t *)p); }
static void FUN_0010137d(short p) { printf("%hd\n", p); }
static void FUN_001013a8(float p) { printf("%f\n", (double)p); }
static void FUN_001013df(long p) { printf("%ld\n", p); }
static void FUN_00101409(long p) { printf("%ld\n", p); }
static void FUN_00101433(size_t p) { printf("%zu\n", p); }
static void FUN_0010145d(char p) { printf("%02x\n", (unsigned char)p); }
static void FUN_00101487(uint32_t p) { uint32_t w[2] = {p, 0}; printf("%ls\n", (wchar_t *)w); }
static void FUN_001014bd(unsigned p) { printf("%u\n", p); }
static void FUN_001014e4(unsigned char p) { printf("%02x\n", p); }
static void FUN_0010150e(double p) { printf("%g\n", p); }
static void FUN_0010153b(const unsigned *p) { printf("%d -- %d\n", p[0], p[1]); }
static void FUN_0010156d(const unsigned char *p, size_t n) { for (size_t i=0;i<n;i++) printf("%02x",p[i]); puts(""); }
static size_t FUN_00101780(void) { return (size_t)(rand() % 2); }
static size_t FUN_001015cf(unsigned char *out, size_t cap, const char *in) { size_t i=0; while(i<cap && isxdigit((unsigned char)in[2*i]) && isxdigit((unsigned char)in[2*i+1])) { unsigned v; if(sscanf(in+2*i,"%2x",&v)!=1) break; out[i++]=(unsigned char)v; } return i; }
static size_t FUN_001016af(unsigned char *out, size_t cap, const wchar_t *in) { size_t i=0; while(i<cap && iswxdigit(in[2*i]) && iswxdigit(in[2*i+1])) { unsigned v; if(swscanf(in+2*i,L"%2x",&v)!=1) break; out[i++]=(unsigned char)v; } return i; }
int main(void) { return program_main(); }

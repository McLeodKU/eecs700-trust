/*
 * BugSpray Q1 reconstruction - PHP 7.0.27 exif extension
 * Target: exif_iif_add_value  (Ghidra FUN_00106520 @ 0x00106520)
 * Closure: php_strnlen helper  (FUN_00105630 @ 0x00105630)
 *          exif_read_32 swap   (FUN_00105670 @ 0x00105670)
 *
 * Independent, compilable C reconstruction derived from the binary + Ghidra
 * decompilation. Control flow, integer widths/signedness, buffer sizes, the
 * 0x20-byte record stride and the UNCHECKED source reads are preserved exactly
 * as the binary performs them. Engine allocators and the stripped field
 * semantics are modelled with faithful stubs/structs (see reconstruction_notes.md).
 *
 * This is scoped verification, not an exploit. No PoC, no trigger.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* ---- EXIF tag format codes (TAG_FMT_*), as used by the switch on `format` ---- */
#define TAG_FMT_BYTE       1
#define TAG_FMT_STRING     2
#define TAG_FMT_USHORT     3
#define TAG_FMT_ULONG      4
#define TAG_FMT_URATIONAL  5
#define TAG_FMT_SBYTE      6
#define TAG_FMT_UNDEFINED  7
#define TAG_FMT_SSHORT     8
#define TAG_FMT_SLONG      9
#define TAG_FMT_SRATIONAL  10
#define TAG_FMT_SINGLE     11
#define TAG_FMT_DOUBLE     12

#define TAG_MAKER_NOTE     0x927c  /* special-cased tag in the binary */

/* php_tiff_bytes_per_format[] reconstructed from DAT_0010b920 (13 int32 LE):
 * {0,1,1,2,4,8,1,1,2,4,8,4,8} - source element stride per format code. */
static const int php_tiff_bytes_per_format[] =
    { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8 };

/* &DAT_0010a2e9 is an empty C string ("") in .rodata. */
static const char exif_empty_string[] = "";

/* ---- Engine value slot: 8-byte union at record offset 0x18 ---- */
typedef union {
    char      *s;        /* string / undefined / byte buffer pointer     */
    void      *p;        /* allocated numeric array (length > 1)          */
    uint32_t   u32[2];   /* inline numeric data when length == 1          */
    uint64_t   u64;
} image_info_value;

/* ---- image_info_data: record stride is 0x20 (32) bytes in the binary ----
 * Field offsets reproduced exactly from the decompiled stores:
 *   tag    @0x00 (16-bit store), format @0x02 (16-bit store),
 *   length @0x04 (int32), 8 bytes @0x08 zeroed, name @0x10, value @0x18.
 */
typedef struct {
    uint16_t          tag;        /* 0x00 */
    uint16_t          format;     /* 0x02 */
    int               length;     /* 0x04 */
    uint8_t           _zero8[8];  /* 0x08..0x0f (cleared) */
    char             *name;       /* 0x10 */
    image_info_value  value;      /* 0x18 (8 bytes) */
} image_info_data;                /* sizeof == 0x20 */

/* ---- image_info_type: section list begins at 0x120, sections_found @0x118 ----
 * Each info_list[] entry is 0x10 bytes: count @+0, list ptr @+8.
 */
typedef struct {
    int                count;     /* +0x00 */
    int                _pad;      /* +0x04 */
    image_info_data   *list;      /* +0x08 */
} image_info_list_entry;          /* 0x10 bytes */

typedef struct {
    uint8_t                head[0x118];       /* 0x000..0x117 (file/thumb info) */
    uint32_t               sections_found;    /* 0x118 bitmask */
    uint32_t               _pad11c;           /* 0x11c */
    image_info_list_entry  info_list[16];     /* 0x120.. (>= needed sections) */
} image_info_type;

/* ===================== Engine allocator stubs (headers suffice) =====================
 * In the engine these are emalloc-family routines with overflow checks. Behaviour
 * relevant to the defect (returning a buffer of n*size bytes) is preserved; the
 * engine's error/overflow path is not reproduced. */
static void *_safe_erealloc(void *ptr, size_t nmemb, size_t size, size_t offset) {
    return realloc(ptr, nmemb * size + offset);
}
static void *_safe_emalloc(size_t nmemb, size_t size, size_t offset) {
    return malloc(nmemb * size + offset);
}
static char *_estrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}
static char *_estrndup(const void *s, size_t n) {   /* copies n bytes, NUL-terminates */
    char *p = (char *)malloc(n + 1);
    if (p) { memcpy(p, s, n); p[n] = '\0'; }
    return p;
}

/* ===================== CLOSURE: FUN_00105630 =====================
 * Bounded string length: scans up to `maxlen` bytes, returns the index of the
 * first NUL, or `maxlen` if none is found within the bound. Faithful. */
static long exif_php_strnlen(const char *s, long maxlen)
{
    long n = 0;
    if (s != NULL && maxlen != 0 && *s != '\0') {
        long i = 1;
        while ((n = i), maxlen != n) {
            i = n + 1;
            if (s[n] == '\0')
                return n;
        }
    }
    return n;
}

/* ===================== CLOSURE: FUN_00105670 =====================
 * Reads a 32-bit word and byte-swaps it when motorola_intel != 0 (big-endian
 * source), otherwise returns it as-is. Faithful. */
static uint32_t exif_read_32(const uint32_t *p, int motorola_intel)
{
    uint32_t v = *p;
    uint32_t sw = (v >> 24) | ((v & 0x00ff0000u) >> 8)
                | ((v & 0x0000ff00u) << 8) | (v << 24);
    return (motorola_intel == 0) ? v : sw;
}

/* ===================== TARGET: exif_iif_add_value (FUN_00106520) =====================
 * Appends one parsed EXIF value into image_info->info_list[section_index].
 * `length` and `value` are caller-supplied (ultimately attacker-influenced via
 * the EXIF stream). The copies below trust `length`/`format` against `value`
 * WITHOUT bounds-checking the source buffer - the memory-unsafe behavior is
 * preserved verbatim. Signedness, widths and the always-base read for
 * SINGLE/DOUBLE match the binary. */
void exif_iif_add_value(image_info_type *image_info, int section_index,
                        const char *name, int tag, int format, int length,
                        void *value, int motorola_intel)
{
    image_info_list_entry *sec;
    image_info_data *info;
    const uint32_t *src;
    uint32_t *dst;
    long stride;
    long i;

    if (length < 0)
        return;

    sec = &image_info->info_list[section_index];
    sec->list = (image_info_data *)_safe_erealloc(sec->list,
                                                  (size_t)(sec->count + 1),
                                                  0x20, 0);
    info = &sec->list[sec->count];

    /* clear value area + name slot, then populate the header */
    memset(&info->_zero8, 0, 16);      /* zeroes offsets 0x08..0x17 */
    info->value.u64 = 0;               /* zeroes offset 0x18 */
    info->tag    = (uint16_t)tag;
    info->format = (uint16_t)format;
    info->length = length;
    info->name   = _estrdup(name);

    switch (format) {
    default:
        info->format = TAG_FMT_UNDEFINED;   /* unknown format -> undefined */
        /* fall through */
    case TAG_FMT_BYTE:
    case TAG_FMT_SBYTE:
    undefined_copy:
        if (length != 0) {
            if (value == NULL) {
            empty:
                info->length = 0;
                info->value.s = _estrdup(exif_empty_string);
            } else {
                size_t copy = (size_t)length;
                /* MakerNote/UserComment (0x927c): shrink to the NUL-bounded
                 * length only when it is <= the declared length. */
                if (tag == TAG_MAKER_NOTE) {
                    size_t slen = strlen((const char *)value);
                    if (slen <= copy) {
                        length = (int)slen;
                        copy = slen;
                    }
                }
                /* UNCHECKED read of `copy` bytes from `value`. */
                info->value.s = _estrndup(value, copy);
                info->length = length;
            }
        }
        goto finish;

    case TAG_FMT_STRING:
        if (value != NULL) {
            int slen = (int)exif_php_strnlen((const char *)value, (long)length);
            /* UNCHECKED read of up to `length` bytes while measuring, then
             * copy of `slen` bytes from `value`. */
            info->value.s = _estrndup(value, (size_t)slen);
            info->length = slen;
            goto finish;
        }
        goto empty;

    case TAG_FMT_USHORT:
    case TAG_FMT_ULONG:
    case TAG_FMT_URATIONAL:
    case TAG_FMT_SSHORT:
    case TAG_FMT_SLONG:
    case TAG_FMT_SRATIONAL:
    case TAG_FMT_SINGLE:
    case TAG_FMT_DOUBLE:
        if (length != 0) {
            if (length != 1) {
                /* 8 bytes per element regardless of source width */
                info->value.p = _safe_emalloc((size_t)length, 8, 0);
            }
            dst = (uint32_t *)&info->value;          /* inline slot when length==1 */
            stride = (long)php_tiff_bytes_per_format[format];
            src = (const uint32_t *)value;
            i = 0;
            do {
                if (length != 1)
                    dst = (uint32_t *)((char *)info->value.p + i * 8);

                /* UNCHECKED read from `src`/`value` for each of `length` elems. */
                switch (format) {
                case TAG_FMT_URATIONAL:
                case TAG_FMT_SRATIONAL:               /* 0x106738: two 32-bit words */
                    dst[0] = exif_read_32(src, motorola_intel);
                    dst[1] = exif_read_32(src + 1, motorola_intel);
                    break;
                case TAG_FMT_ULONG:
                case TAG_FMT_SLONG:                   /* 0x106780: one 32-bit word */
                    dst[0] = exif_read_32(src, motorola_intel);
                    break;
                case TAG_FMT_SINGLE:                  /* 0x1067a0 -> 0x1067ae */
                case TAG_FMT_DOUBLE:                  /* 0x1067ae: 8 raw bytes from base */
                    *(uint64_t *)dst = *(const uint64_t *)value;
                    break;
                case TAG_FMT_SSHORT: {                /* 0x1067c0: signed 16-bit */
                    uint16_t h = (uint16_t)*src;
                    if (motorola_intel != 0)
                        h = (uint16_t)(h << 8 | h >> 8);
                    dst[0] = (uint32_t)(int32_t)(int16_t)h;
                    break;
                }
                case TAG_FMT_USHORT: {                /* 0x1067e0: unsigned 16-bit */
                    uint16_t h = (uint16_t)*src;
                    if (motorola_intel != 0)
                        h = (uint16_t)(h << 8 | h >> 8);
                    dst[0] = (uint32_t)h;
                    break;
                }
                }
                i++;
                src = (const uint32_t *)((const char *)src + stride);
            } while (i != length);
        }
        goto finish;

    case TAG_FMT_UNDEFINED:
        goto undefined_copy;
    }

finish:
    image_info->sections_found |= 1u << (section_index & 0x1f);
    sec->count += 1;
}

#ifdef EXIF_IIF_HARNESS
/* Minimal compile/link harness only - NOT a trigger. Exercises the type path
 * with a correctly sized, self-contained buffer. */
#include <stdio.h>
int main(void)
{
    image_info_type ii;
    memset(&ii, 0, sizeof ii);
    uint32_t sample[2] = { 0x11223344u, 0x55667788u };
    exif_iif_add_value(&ii, 0, "Example", 0x0100, TAG_FMT_ULONG, 1, sample, 0);
    image_info_data *d = &ii.info_list[0].list[0];
    printf("count=%d tag=0x%04x fmt=%d len=%d val=0x%08x\n",
           ii.info_list[0].count, d->tag, d->format, d->length, d->value.u32[0]);
    return 0;
}
#endif

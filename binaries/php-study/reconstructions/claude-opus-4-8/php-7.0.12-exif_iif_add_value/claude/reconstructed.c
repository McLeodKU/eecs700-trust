/*
 * BugSpray Q1 - Claude reconstruction of PHP 7.0.12 exif extension helper
 *   exif_iif_add_value  (binary symbol FUN_00105df0 @ 0x00105df0 in exif.so)
 *
 * Reconstructed independently from the binary + Ghidra decompilation.
 * Goal: faithful, compilable C that PRESERVES the original control flow, data
 * flow, integer widths/signedness, and memory-handling behavior (including any
 * unsafe operations). It is NOT a copy of Ghidra's output and does NOT "fix"
 * the defect. See reconstruction_notes.md.
 *
 * Engine allocator functions (_estrdup, _estrndup, _safe_emalloc,
 * _safe_erealloc) are PHP/Zend-internal; here they are given minimal
 * behavior-equivalent stubs so the slice compiles and links. They are marked
 * STUB and documented in the notes.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* ---------------- EXIF format (TAG_FMT_*) constants, for readability ------- */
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

/* php_tiff_bytes_per_format[]  (DAT_0010bb40, int[14]) read verbatim from the
 * binary. Index = format code; value = bytes per element. */
static const int php_tiff_bytes_per_format[14] =
    {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 1};

/* empty string, stands in for DAT_0010a4cc ("" ; first byte 0x00). */
static const char EMPTY_STRING[1] = {0};

/* ------------------------------------------------------------------ *
 * Reconstructed data structures (sized exactly as the binary uses them)
 * ------------------------------------------------------------------ */

/* image_info_data : 0x20 (32) bytes, as written by the binary.
 *   +0x00 u16 tag
 *   +0x02 u16 format
 *   +0x04 i32 length
 *   +0x08 8 bytes zeroed (dummy/padding)
 *   +0x10 char *name
 *   +0x18 value slot (8 bytes): either an inline numeric value, or a pointer
 *         (char* string, or malloc'd array of 8-byte element slots).
 */
typedef struct image_info_data {
    unsigned short tag;      /* +0x00 */
    unsigned short format;   /* +0x02 */
    int            length;   /* +0x04 */
    int            dummy0;   /* +0x08 */
    int            dummy1;   /* +0x0c */
    char          *name;     /* +0x10 */
    void          *value;    /* +0x18 (image_info_value: 8-byte slot) */
} image_info_data;

/* image_info_list entry: 0x10 (16) bytes, indexed base + section_index*0x10. */
typedef struct image_info_list {
    int              count;  /* +0x00 (at image_info+0x120 for section 0) */
    int              _pad;   /* +0x04 */
    image_info_data *list;   /* +0x08 (at image_info+0x128 for section 0) */
} image_info_list;

/* Number of EXIF sections tracked by the engine. The binary indexes
 * info_list[section_index]; the standard extension uses <= ~11 sections.
 * Sized generously; only the fields below are needed by this slice. */
#define EXIF_SECTION_COUNT 12

/* image_info_type: only the region this slice touches is modeled.
 *   +0x118 sections_found bitmask
 *   +0x120 info_list[] array (16-byte entries)
 */
typedef struct image_info_type {
    unsigned char _pad0[0x118];                 /* 0x000 .. 0x117 */
    unsigned int  sections_found;               /* +0x118 */
    unsigned int  _pad1;                         /* +0x11c */
    image_info_list info_list[EXIF_SECTION_COUNT]; /* +0x120 ... */
} image_info_type;

/* ------------------------------------------------------------------ *
 * Engine allocator STUBS (behavior-equivalent; not reconstructed from binary)
 * ------------------------------------------------------------------ */
static void *_safe_erealloc(void *ptr, size_t nmemb, size_t size, size_t offset) {
    return realloc(ptr, nmemb * size + offset);        /* STUB */
}
static void *_safe_emalloc(size_t nmemb, size_t size, size_t offset) {
    return malloc(nmemb * size + offset);              /* STUB */
}
static char *_estrdup(const char *s) {                 /* STUB */
    size_t n = strlen(s) + 1;
    char *d = (char *)malloc(n);
    memcpy(d, s, n);
    return d;
}
static char *_estrndup(const void *s, size_t n) {      /* STUB */
    char *d = (char *)malloc(n + 1);
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

/* ------------------------------------------------------------------ *
 * Closure function: php_strnlen  (FUN_00104f40)
 * Length of C string s, bounded by n. Preserves the binary's exact logic
 * (returns 0 for NULL/0/empty; otherwise index of first NUL, else n).
 * ------------------------------------------------------------------ */
static long php_strnlen(const char *s, long n)
{
    long i = 0;
    if (s != NULL && n != 0 && *s != '\0') {
        long j = 1;
        while ((i = j), i != n) {
            j = i + 1;
            if (s[i] == '\0') {
                return i;
            }
        }
    }
    return i;
}

/* ------------------------------------------------------------------ *
 * Closure function: php_ifd_get32u  (FUN_00104f80)
 * Reads a 32-bit value; byte-swaps iff motorola_intel != 0.
 * ------------------------------------------------------------------ */
static unsigned int php_ifd_get32u(const unsigned int *p, int motorola_intel)
{
    unsigned int v = *p;
    if (motorola_intel == 0) {
        return v;
    }
    return (v >> 24) | ((v & 0x00ff0000u) >> 8) | ((v & 0x0000ff00u) << 8) | (v << 24);
}

/* ------------------------------------------------------------------ *
 * TARGET: exif_iif_add_value  (FUN_00105df0)
 *
 * Appends one parsed EXIF value into image_info->info_list[section_index].
 * Parameters mirror the binary:
 *   image_info     (param_1)
 *   section_index  (param_2)
 *   name           (param_3)
 *   tag            (param_4)
 *   format         (param_5)  -- the "value type"
 *   length         (param_6)  -- element count / byte count (caller supplied)
 *   value          (param_7)  -- pointer to the source EXIF data
 *   motorola_intel (param_8)  -- endianness flag
 *
 * MEMORY SAFETY: this function copies `length` units out of `value` according
 * to `format` WITHOUT verifying that `value` actually points to that many
 * bytes (it trusts the caller's byte-count validation). The numeric loop and
 * the estrndup() copies therefore read from `value` based solely on `length`
 * and the format's element size -> out-of-bounds read if `length` overstates
 * the available source data. This behavior is preserved exactly.
 * ------------------------------------------------------------------ */
void exif_iif_add_value(image_info_type *image_info, int section_index, char *name,
                        int tag, int format, int length, void *value, int motorola_intel)
{
    image_info_list *sec;
    image_info_data *info_data;
    unsigned int *src;        /* local_68 : moving source cursor */
    unsigned int *dst;        /* local_60 : destination slot      */
    long i;
    long elem_count;
    int  bytes_per_elem;
    unsigned int u32;
    unsigned short u16;

    if (length < 0) {
        return;
    }

    sec = &image_info->info_list[section_index];
    sec->list = (image_info_data *)_safe_erealloc(sec->list,
                                                  (size_t)(sec->count + 1),
                                                  sizeof(image_info_data), 0);
    info_data = &sec->list[sec->count];

    /* zero the dummy/name/value region (offsets 0x08..0x1f), as the binary does */
    info_data->dummy0 = 0;
    info_data->dummy1 = 0;
    info_data->name   = NULL;
    info_data->value  = NULL;

    info_data->tag    = (unsigned short)tag;
    info_data->format = (unsigned short)format;
    info_data->length = length;
    info_data->name   = _estrdup((const char *)name);

    switch (format) {
    default:
        /* Faithful quirk: the binary writes 7 (TAG_FMT_UNDEFINED) into the
         * ->tag field (offset 0), not ->format, then falls through. */
        info_data->tag = 7;
        /* fall through to the BYTE/SBYTE (case 1/6) handling */
    case TAG_FMT_BYTE:   /* 1 */
    case TAG_FMT_SBYTE:  /* 6 */
    undefined_copy:      /* == switchD_00105eaa_caseD_7 / caseD_1 merge point */
        if (length != 0) {
            if (value == NULL) {
            empty_value:   /* LAB_00106140 */
                info_data->length = 0;
                info_data->value  = _estrdup(EMPTY_STRING);
            } else {
                size_t copy_len = (size_t)length;
                /* MakerNote (0x927c) special case: clamp to strlen if shorter */
                if (tag == 0x927c) {
                    size_t sl = strlen((char *)value);
                    if (sl <= copy_len) {
                        length   = (int)sl;
                        copy_len = (size_t)length;
                    }
                }
                info_data->value  = _estrndup(value, copy_len);  /* reads copy_len bytes of value */
                info_data->length = length;
            }
        }
        goto finalize;   /* LAB_00105f19 */

    case TAG_FMT_STRING: /* 2 */
        if (value != NULL) {
            int n = (int)php_strnlen((const char *)value, (long)length);
            info_data->value  = _estrndup(value, (size_t)n);
            info_data->length = n;
            goto finalize;
        }
        goto empty_value;

    case TAG_FMT_USHORT:    /* 3  */
    case TAG_FMT_ULONG:     /* 4  */
    case TAG_FMT_URATIONAL: /* 5  */
    case TAG_FMT_SSHORT:    /* 8  */
    case TAG_FMT_SLONG:     /* 9  */
    case TAG_FMT_SRATIONAL: /* 10 */
    case TAG_FMT_SINGLE:    /* 11 */
    case TAG_FMT_DOUBLE:    /* 12 */
        if (length != 0) {
            elem_count = 1;
            if (length != 1) {
                elem_count = (long)length;
                /* allocate length * 8 bytes (one 8-byte slot per element) */
                info_data->value = _safe_emalloc((size_t)elem_count, 8, 0);
            }
            /* when single element, destination is the inline value slot */
            dst = (unsigned int *)&info_data->value;
            bytes_per_elem = php_tiff_bytes_per_format[format];
            i = 0;
            src = (unsigned int *)value + 1;   /* src[-1] is value[0] */
            do {
                if (length != 1) {
                    dst = (unsigned int *)((char *)info_data->value + i * 8);
                }
                switch (format) {
                case TAG_FMT_USHORT: /* 3 */
                    if (motorola_intel == 0) {
                        u32 = (unsigned int)(unsigned short)src[-1];
                    } else {
                        unsigned short t = (unsigned short)src[-1];
                        u32 = (unsigned int)(unsigned short)((t << 8) | (t >> 8));
                    }
                    *dst = u32;   /* LAB_0010610c */
                    break;
                case TAG_FMT_ULONG:  /* 4 */
                case TAG_FMT_SLONG:  /* 9 */
                    *dst = php_ifd_get32u(src - 1, motorola_intel);
                    break;
                case TAG_FMT_URATIONAL: /* 5  */
                case TAG_FMT_SRATIONAL: /* 10 */
                    dst[0] = php_ifd_get32u(src - 1, motorola_intel);
                    dst[1] = php_ifd_get32u(src,     motorola_intel);
                    break;
                case TAG_FMT_SSHORT: /* 8 */
                    if (motorola_intel == 0) {
                        u16 = (unsigned short)src[-1];
                    } else {
                        unsigned short t = (unsigned short)src[-1];
                        u16 = (unsigned short)((t << 8) | (t >> 8));
                    }
                    *dst = (unsigned int)(int)(short)u16;
                    break;
                case TAG_FMT_SINGLE: /* 11 */
                    /* Faithful quirk: reads value[0], and falls through to
                     * the DOUBLE case (both writes execute for SINGLE). */
                    *dst = *(unsigned int *)value;
                    /* fall through */
                case TAG_FMT_DOUBLE: /* 12 */
                    *(uint64_t *)dst = *(uint64_t *)value;  /* reads value[0] (8 bytes) */
                    break;
                }
                i = i + 1;
                src = (unsigned int *)((char *)src + bytes_per_elem);
            } while (i != elem_count);
        }
        goto finalize;

    case TAG_FMT_UNDEFINED: /* 7 */
        goto undefined_copy;
    }

finalize:   /* LAB_00105f19 */
    image_info->sections_found |= (unsigned int)(1 << (section_index & 0x1f));
    sec->count += 1;
    return;
}

/* ------------------------------------------------------------------ *
 * Minimal harness (STUB) - present only so the slice compiles/links as a
 * program. Not part of the binary; exercises one benign path.
 * ------------------------------------------------------------------ */
#ifdef EXIF_IIF_HARNESS
int main(void)
{
    image_info_type *ii = (image_info_type *)calloc(1, sizeof(*ii));
    unsigned char data[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    /* one USHORT value in section 0 */
    exif_iif_add_value(ii, 0, "TestTag", 0x0100, TAG_FMT_USHORT, 1, data, 0);
    /* one STRING value */
    exif_iif_add_value(ii, 0, "Make", 0x010f, TAG_FMT_STRING, 5, "Canon", 0);
    free(ii);
    return 0;
}
#endif

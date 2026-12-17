/*
 * BugSpray Q1 (PHP, function-scoped) -- Claude reconstruction
 * Target : exif_process_IFD_in_TIFF  (binary: FUN_002b2500 @ 0x002b2500)
 * Binary : libphp5.so (php 5.6.12 engine, exif statically linked)
 *
 * This is an INDEPENDENT, compilable C reconstruction derived from the binary
 * and Ghidra's decompilation (ghidra/decompiled.c). It is NOT a copy of the
 * decompiler output: raw offset casts are replaced with a reconstructed
 * image_info_type whose field offsets are pinned with _Static_assert so that
 * the reproduced pointer/arithmetic semantics match the binary exactly.
 *
 * FIDELITY: control flow, the two-pass IFD parse, integer widths/signedness,
 * the IFD-directory size formula (12*entries + 6), the out-of-line value
 * offset/length arithmetic, the (weak) bounds checks, the nesting-depth guard
 * (< 0x65), the thumbnail read, and the sub-IFD recursion are preserved as the
 * binary performs them. The memory-handling behaviour (and thus the defect) is
 * NOT altered. See reconstruction_notes.md.
 *
 * Compile (slice as object): gcc -c -std=c11 -Wall reconstructed.c
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ------------------------------------------------------------------ *
 *  Minimal engine typedefs (standard-library-backed where possible)  *
 * ------------------------------------------------------------------ */
typedef struct php_stream php_stream;        /* opaque engine stream */
typedef const void *tag_table_type;          /* opaque EXIF tag-name table */

#ifndef SEEK_SET
#define SEEK_SET 0
#endif

/* exif file-section record: exactly 0x18 bytes in the binary.
 * byte 0x00: type   byte 0x08: size   byte 0x10: data                */
typedef struct {
    uint32_t type;      /* 0x00 */
    uint32_t _pad;      /* 0x04 */
    size_t   size;      /* 0x08 */
    void    *data;      /* 0x10 */
} exif_file_section;
_Static_assert(sizeof(exif_file_section) == 0x18, "section must be 0x18 bytes");
_Static_assert(offsetof(exif_file_section, size) == 0x08, "section.size @ 0x08");
_Static_assert(offsetof(exif_file_section, data) == 0x10, "section.data @ 0x10");

/* Reconstructed image_info_type. Only the fields the target touches are named;
 * the rest is padding so each named field lands on its binary byte offset. */
typedef struct {
    php_stream *infile;                         /* 0x000 */
    char        _p008[0x018 - 0x008];
    size_t      FileSize;                       /* 0x018 */
    char        _p020[0x024 - 0x020];
    int         Height;                         /* 0x024 (tags 0x101/0xa003) */
    int         Width;                          /* 0x028 (tags 0x100/0xa002) */
    int         photometric;                    /* 0x02c (tag 0x106)         */
    char        _p030[0x070 - 0x030];
    int         motorola_intel;                 /* 0x070 (byte order)        */
    char        _p074[0x0e8 - 0x074];
    int         Thumbnail_filetype;             /* 0x0e8 */
    char        _p0ec[0x100 - 0x0ec];
    size_t      Thumbnail_size;                 /* 0x100 */
    size_t      Thumbnail_offset;               /* 0x108 */
    void       *Thumbnail_data;                 /* 0x110 */
    unsigned int sections_found;                /* 0x118 */
    char        _p11c[0x200 - 0x11c];
    int         read_thumbnail;                 /* 0x200 */
    char        _p204[0x208 - 0x204];
    int         ifd_nesting_level;              /* 0x208 */
    char        _p20c[0x210 - 0x20c];
    int         sections_count;                 /* 0x210 */
    char        _p214[0x218 - 0x214];
    exif_file_section *sections;                /* 0x218 */
} image_info_type;
_Static_assert(offsetof(image_info_type, FileSize)           == 0x018, "FileSize");
_Static_assert(offsetof(image_info_type, Height)             == 0x024, "Height");
_Static_assert(offsetof(image_info_type, Width)              == 0x028, "Width");
_Static_assert(offsetof(image_info_type, photometric)        == 0x02c, "photometric");
_Static_assert(offsetof(image_info_type, motorola_intel)     == 0x070, "motorola_intel");
_Static_assert(offsetof(image_info_type, Thumbnail_filetype) == 0x0e8, "thumb filetype");
_Static_assert(offsetof(image_info_type, Thumbnail_size)     == 0x100, "thumb size");
_Static_assert(offsetof(image_info_type, Thumbnail_offset)   == 0x108, "thumb offset");
_Static_assert(offsetof(image_info_type, Thumbnail_data)     == 0x110, "thumb data");
_Static_assert(offsetof(image_info_type, sections_found)     == 0x118, "sections_found");
_Static_assert(offsetof(image_info_type, read_thumbnail)     == 0x200, "read_thumbnail");
_Static_assert(offsetof(image_info_type, ifd_nesting_level)  == 0x208, "ifd_nesting_level");
_Static_assert(offsetof(image_info_type, sections_count)     == 0x210, "sections_count");
_Static_assert(offsetof(image_info_type, sections)           == 0x218, "sections");

/* EXIF format -> byte-size table (binary: DAT_00581ca0, dword stride).
 * Format codes 1..12; code 13 is accepted by the loop guard (< 0xe), so the
 * table is padded to index 13 faithfully (the binary indexes table[type]).   */
static const int php_tiff_bytes_per_format[16] =
    {0,1,1,2,4,8,1,1,2,4,8,4,8,0,0,0};

/* Opaque tag-name tables selected by section_index (binary: bc5140/bc5360/bc50c0) */
extern const char tag_table_A;   /* section == 9  */
extern const char tag_table_B;   /* default       */
extern const char tag_table_C;   /* section == 10 */

/* ------------------------------------------------------------------ *
 *  Engine / libc externs used by the slice                           *
 * ------------------------------------------------------------------ */
extern size_t php_stream_read(php_stream *s, void *buf, size_t n);
extern int    php_stream_seek(php_stream *s, long off, int whence);
extern void  *safe_emalloc(size_t nmemb, size_t size, size_t offset);

/* ================================================================== *
 *  Reconstructed closure helpers (faithful)                          *
 * ================================================================== */

/* FUN_002af580 : php_ifd_get32u / get32s -- read 4 bytes honouring byte order */
static unsigned int php_ifd_get32u(const void *p, int motorola_intel)
{
    unsigned int v;
    memcpy(&v, p, sizeof(v));               /* binary does a raw *(uint*) load */
    if (motorola_intel == 0)
        return v;                            /* Intel (little-endian host) */
    return  v >> 24 | (v & 0x00ff0000) >> 8
          | (v & 0x0000ff00) << 8 | v << 24; /* Motorola (big-endian) swap  */
}

/* 16-bit directory reads are done inline in the binary (not via FUN_002af580) */
static unsigned int php_ifd_get16u(const void *p, int motorola_intel)
{
    unsigned short v;
    memcpy(&v, p, sizeof(v));
    if (motorola_intel == 0)
        return v;
    return (unsigned short)(v << 8 | v >> 8);
}

/* FUN_002b0170 : exif_file_sections_add -- append a section, return its index */
static int exif_file_sections_add(image_info_type *ImageInfo,
                                  unsigned int type, size_t size, void *ignored)
{
    int idx = ImageInfo->sections_count;
    (void)ignored;
    ImageInfo->sections = realloc(ImageInfo->sections,
                                  (size_t)(idx + 1) * sizeof(exif_file_section));
    ImageInfo->sections[idx].type = 0xffff;
    ImageInfo->sections[idx].size = 0;
    ImageInfo->sections[idx].data = NULL;
    ImageInfo->sections_count = idx + 1;
    ImageInfo->sections[idx].type = type;
    ImageInfo->sections[idx].data = (size != 0) ? safe_emalloc(size, 1, 0) : NULL;
    ImageInfo->sections[idx].size = size;
    return idx;
}

/* FUN_002af9d0 : exif_file_sections_realloc -- grow section idx to `size` */
static int exif_file_sections_realloc(image_info_type *ImageInfo, int idx, size_t size)
{
    if (idx < ImageInfo->sections_count) {
        ImageInfo->sections[idx].data = realloc(ImageInfo->sections[idx].data, size);
        ImageInfo->sections[idx].size = size;
        return 0;
    }
    /* exif_error_docref(... "Illegal reallocating of undefined file section") */
    return -1;
}

/* ================================================================== *
 *  Documented STUBS (faithful signatures; bodies stand in)           *
 * ================================================================== */

/* FUN_002af110 : exif_error_docref (variadic logger). No effect on memory of
 * the slice; stubbed to a no-op so control flow/call sites are preserved. */
static void exif_error_docref(const char *docref, image_info_type *ImageInfo,
                              int type, const char *fmt, ...)
{ (void)docref; (void)ImageInfo; (void)type; (void)fmt; }

/* FUN_002aeed0 : exif_get_tagname. Used only to format error-message text.
 * Stub returns the caller-provided buffer unchanged. */
static void *exif_get_tagname(unsigned int tag, void *buf, unsigned int len,
                             const void *table)
{ (void)tag; (void)len; (void)table; return buf; }

/* FUN_002b1160 : exif_process_IFD_TAG -- large, self-contained sibling parser
 * (own closure: multibyte conversion, makernote, nested IFD-in-JPEG). Faithful
 * stub: returns success (1) so the target's loop and bounds handling are
 * exercised. The target-side offset_base/IFDlength it is passed are preserved. */
static int exif_process_IFD_TAG(image_info_type *ImageInfo, unsigned char *dir_entry,
                               long offset_base, size_t IFDlength, size_t displacement,
                               int section_index, int ReadNextIFD, tag_table_type table)
{
    (void)ImageInfo; (void)dir_entry; (void)offset_base; (void)IFDlength;
    (void)displacement; (void)section_index; (void)ReadNextIFD; (void)table;
    return 1;
}

/* FUN_002b0230 : TIFF thumbnail (re)builder. Secondary; stubbed as a no-op. */
static void exif_thumbnail_build(image_info_type *ImageInfo) { (void)ImageInfo; }

/* ================================================================== *
 *  TARGET: exif_process_IFD_in_TIFF  (FUN_002b2500)                  *
 * ================================================================== */
int exif_process_IFD_in_TIFF(image_info_type *ImageInfo, size_t dir_offset, int section_index)
{
    tag_table_type tag_table;
    int            sn;              /* section index from sections_add (iVar2)   */
    int            next_ifd;        /* next-IFD offset read from dir tail (iVar3) */
    size_t         ifd_size;        /* 12*num + 6, bytes read for the directory   */
    size_t         ifd_extent;      /* local_d0: running extent incl. out-of-line */
    unsigned int   num_entries;     /* uVar17                                     */
    int            motorola;        /* local_e0 (cached ImageInfo->motorola_intel)*/
    exif_file_section *sec;         /* the section record for this IFD            */
    unsigned char *dir;             /* section data base (lVar20)                 */
    unsigned char *entry;           /* current directory entry (puVar1)           */
    long           off;             /* byte cursor into directory (lVar18)        */
    size_t         inline_val;      /* local_b8                                   */

    /* tag table selection (binary: bc5140 / bc5360 / bc50c0) */
    tag_table = &tag_table_B;
    if (section_index == 9)        tag_table = &tag_table_A;
    else if (section_index == 10)  tag_table = &tag_table_C;

    /* directory nesting-depth guard (< 0x65) -- else fall through to "return 0" */
    if (ImageInfo->ifd_nesting_level >= 0x65)
        return 0;

    if (ImageInfo->FileSize < dir_offset + 2) {
        exif_error_docref(0, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)");
        return 0;
    }

    sn  = exif_file_sections_add(ImageInfo, 0x123, 2, NULL);
    sec = &ImageInfo->sections[sn];
    php_stream_seek(ImageInfo->infile, (long)dir_offset, SEEK_SET);
    php_stream_read(ImageInfo->infile, sec->data, 2);

    num_entries = php_ifd_get16u(sec->data, ImageInfo->motorola_intel);
    ifd_size    = (size_t)(int)(num_entries * 0xc + 6);

    if (dir_offset + ifd_size > ImageInfo->FileSize) {
        exif_error_docref(0, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)");
        return 0;
    }

    if (exif_file_sections_realloc(ImageInfo, sn, ifd_size) != 0)
        return 0;

    /* read the remainder of the directory (entries + next-IFD pointer) */
    php_stream_read(ImageInfo->infile, (unsigned char *)sec->data + 2, ifd_size - 2);
    motorola = ImageInfo->motorola_intel;
    dir      = (unsigned char *)sec->data;
    /* next-IFD pointer lives in the last 4 bytes of the directory */
    next_ifd = (int)php_ifd_get32u(dir + ifd_size - 4, motorola);

    ifd_extent = ifd_size;

    /* ---- first pass: compute full IFD extent + snapshot inline dimensions -- */
    off = 2;
    inline_val = 0;
    if (num_entries != 0) {
        for (;;) {
            unsigned int tag, type, byte_count;
            size_t new_extent = ifd_extent;

            entry = dir + off;
            tag   = php_ifd_get16u(entry,     motorola);
            type  = php_ifd_get16u(entry + 2, motorola);

            if (type == 0 || type > 0xd) {
                /* illegal format code -> switch to BYTE, re-read count */
                exif_error_docref(0, ImageInfo, 8,
                    "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE");
                motorola   = ImageInfo->motorola_intel;
                byte_count = php_ifd_get32u(entry + 4, motorola);
                dir        = (unsigned char *)ImageInfo->sections[sn].data;
                if (byte_count > 4)
                    goto out_of_line;
                goto inline_value;
            }

            {
                unsigned int components = php_ifd_get32u(entry + 4, motorola);
                byte_count = components * (unsigned)php_tiff_bytes_per_format[type];
            }

            if (byte_count < 5) {
                /* value stored inline in the 4-byte value field (entry+8) */
                if (type == 4)        inline_val = php_ifd_get32u(entry + 8, motorola);        /* LONG   */
                else if (type == 3)   inline_val = php_ifd_get16u(entry + 8, motorola);        /* SHORT  */
                else if (type == 8)   inline_val = (size_t)(short)php_ifd_get16u(entry + 8, motorola); /* SSHORT */
                else if (type == 9)   inline_val = php_ifd_get32u(entry + 8, motorola);        /* SLONG  */
inline_value:
                if (tag == 0x106) {
                    if (inline_val < 9) {
                        size_t bit = (size_t)1 << (inline_val & 0x3f);
                        if ((bit & 0x16c) == 0) {
                            if ((bit & 0x13) != 0) { ImageInfo->photometric = 0; goto advance; }
                        } else {
                            ImageInfo->photometric = 1;
                        }
                    }
                } else if (tag == 0x100 || tag == 0xa002) {
                    ImageInfo->Width = (int)inline_val; goto advance;
                } else if (tag == 0x101 || tag == 0xa003) {
                    ImageInfo->Height = (int)inline_val;
                }
            } else {
                size_t value_offset, value_end;
out_of_line:
                value_offset = php_ifd_get32u(entry + 8, motorola);
                value_end    = value_offset + byte_count;
                /* NOTE (defect-relevant): extent grows from attacker-supplied
                 * offset+byte_count; only the exactly-contiguous & in-range
                 * case leaves the extent unchanged. */
                new_extent = value_end - dir_offset;
                if (value_offset == dir_offset + ifd_extent &&
                    value_end   <= dir_offset + ifd_extent)
                    new_extent = ifd_extent;
            }
advance:
            ifd_extent = new_extent;
            off += 0xc;
            if (off == (long)((num_entries - 1) * 0xc + 0xe))
                break;
            dir = (unsigned char *)ImageInfo->sections[sn].data;
        }
    }
    sec = &ImageInfo->sections[sn];

    /* ---- boundary checks on the computed extent ------------------------- */
    if (ImageInfo->FileSize < dir_offset + sec->size) {
        exif_error_docref(0, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)");
        return 0;
    }

    if (ifd_extent > ifd_size) {
        if (ImageInfo->FileSize < ifd_extent + dir_offset) {
            exif_error_docref(0, ImageInfo, 2,
                "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)");
            return 0;
        }
        if (exif_file_sections_realloc(ImageInfo, sn, ifd_extent) != 0)
            return 0;
        php_stream_read(ImageInfo->infile,
                        (unsigned char *)ImageInfo->sections[sn].data + ifd_size,
                        ifd_extent - ifd_size);
    }

    /* ---- second pass: process each entry / recurse into sub-IFDs -------- */
    dir      = (unsigned char *)ImageInfo->sections[sn].data;
    motorola = ImageInfo->motorola_intel;
    off = 2;
    if (num_entries != 0) {
        for (;;) {
            unsigned int tag;
            dir   = (unsigned char *)ImageInfo->sections[sn].data;
            entry = dir + off;
            tag   = php_ifd_get16u(entry, motorola);

            if (tag == 0x8769 || tag == 0xa005 || tag == 0x8825 || tag == 0x14a) {
                int sub;
                size_t sub_offset;
                if (tag == 0x8769)      { ImageInfo->sections_found |= 0x80;  sub = 7;  }
                else if (tag == 0x14a)  { ImageInfo->sections_found |= 0x10;  sub = 4;  }
                else if (tag == 0x8825) { ImageInfo->sections_found |= 0x200; sub = 9;  }
                else /* 0xa005 */       { ImageInfo->sections_found |= 0x400; sub = 10; }

                sub_offset = php_ifd_get32u(entry + 8, motorola);
                ImageInfo->ifd_nesting_level++;
                exif_process_IFD_in_TIFF(ImageInfo, sub_offset, sub);

                if (section_index != 4 && tag == 0x14a &&
                    ImageInfo->Thumbnail_filetype != 0 &&
                    ImageInfo->Thumbnail_size != 0 && ImageInfo->Thumbnail_offset != 0 &&
                    ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_data == NULL) {
                    size_t n;
                    ImageInfo->Thumbnail_data = safe_emalloc(ImageInfo->Thumbnail_size, 1, 0);
                    php_stream_seek(ImageInfo->infile, (long)ImageInfo->Thumbnail_offset, SEEK_SET);
                    n = php_stream_read(ImageInfo->infile, ImageInfo->Thumbnail_data,
                                        ImageInfo->Thumbnail_size);
                    if (n < ImageInfo->Thumbnail_size)
                        exif_error_docref(0, ImageInfo, 2, "%s");
                    if (ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_offset != 0)
                        exif_thumbnail_build(ImageInfo);
                }
            } else {
                if (exif_process_IFD_TAG(ImageInfo, entry, (long)((char *)dir - (long)dir_offset),
                                         ifd_extent, 0, section_index, 0, tag_table) == 0)
                    return 0;
            }

            off += 0xc;
            if ((size_t)off == (num_entries - 1) * 0xc + 0xe)
                break;
            motorola = ImageInfo->motorola_intel;
        }
    }

    /* ---- next-IFD recursion + top-level thumbnail fetch ----------------- */
    if (next_ifd != 0 && section_index != 4) {
        ImageInfo->ifd_nesting_level++;
        exif_process_IFD_in_TIFF(ImageInfo, (size_t)next_ifd, 4);

        if (ImageInfo->Thumbnail_data == NULL &&
            ImageInfo->Thumbnail_offset != 0 && ImageInfo->Thumbnail_size != 0 &&
            ImageInfo->read_thumbnail != 0) {
            size_t n;
            ImageInfo->Thumbnail_data = safe_emalloc(ImageInfo->Thumbnail_size, 1, 0);
            php_stream_seek(ImageInfo->infile, (long)ImageInfo->Thumbnail_offset, SEEK_SET);
            n = php_stream_read(ImageInfo->infile, ImageInfo->Thumbnail_data,
                                ImageInfo->Thumbnail_size);
            if (n < ImageInfo->Thumbnail_size)
                exif_error_docref(0, ImageInfo, 2, "%s",
                    "Thumbnail goes IFD boundary or end of file reached");
            if (ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_offset != 0)
                exif_thumbnail_build(ImageInfo);
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ *
 *  Stub definitions for engine externs so the slice also LINKS.      *
 *  (Marked clearly as harness stubs; not part of the target.)        *
 * ------------------------------------------------------------------ */
#ifdef EXIF_SLICE_HARNESS
const char tag_table_A = 0; const char tag_table_B = 0; const char tag_table_C = 0;
size_t php_stream_read(php_stream *s, void *buf, size_t n){ (void)s;(void)buf; return n; }
int    php_stream_seek(php_stream *s, long off, int whence){ (void)s;(void)off;(void)whence; return 0; }
void  *safe_emalloc(size_t nmemb, size_t size, size_t offset){ return malloc(nmemb*size+offset); }
int main(void){ return 0; }
#endif

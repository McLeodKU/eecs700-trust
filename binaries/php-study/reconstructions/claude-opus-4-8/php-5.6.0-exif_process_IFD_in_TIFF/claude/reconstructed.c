/*
 * BugSpray Q1 reconstruction (Claude, model claude-opus-4-8)
 * Target: exif_process_IFD_in_TIFF  (libphp5.so / PHP 5.6.0~beta4, era 2.4.9)
 *         == FUN_002b0790 @ 0x002b0790  (internal/static, no symbol)
 *
 * This is an INDEPENDENT reconstruction from the binary + Ghidra decompilation,
 * NOT a copy of Ghidra's output. Control flow, data flow, integer widths and
 * signedness, buffer sizes, byte-order handling and the memory-unsafe operations
 * are preserved exactly as the binary performs them (see reconstruction_notes.md).
 *
 * Stubs (marked /STUB/) stand in for deep-closure / engine routines so the TARGET
 * slice is coherent and compiles; they do not alter the target's behaviour.
 *
 * Build (library / object, no engine run):
 *   gcc -std=gnu11 -c -Wall -Wextra reconstructed.c -o reconstructed.o
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>

/* ----- SEEK constant used by php_stream_seek (3rd arg is 0 == SEEK_SET) ----- */
#ifndef SEEK_SET
#define SEEK_SET 0
#endif

/* ===========================================================================
 * Engine/type reconstruction (only what the target slice needs)
 * =========================================================================*/

typedef struct php_stream php_stream;           /* opaque engine stream */

/* One parsed file "section" (exif maintains an array of these).  24 bytes. */
typedef struct {                 /* sizeof == 0x18 */
    int    type;                 /* +0x00  (default 0xffff; TIFF dir => 0x123) */
    /* 4 bytes padding to align the following long */
    size_t size;                 /* +0x08  bytes allocated for `data`          */
    char  *data;                 /* +0x10  section bytes                        */
} image_info_file_section;

/*
 * image_info_type: reconstructed with exact byte offsets observed in the
 * binary (param_1 is undefined8*, accesses are at fixed byte offsets).
 * Only fields touched by the target are named; the rest is explicit padding.
 * _Static_assert()s below lock the layout.
 */
typedef struct {
    php_stream *infile;                 /* 0x000  param_1[0]   */
    char        _p008[0x018 - 0x008];
    size_t      FileSize;               /* 0x018  param_1[3]   */
    int         FileType;               /* 0x020  *(int*)(param_1+4) */
    int         Height;                 /* 0x024  tag 0x101/0xa003 */
    int         Width;                  /* 0x028  tag 0x100/0xa002 */
    int         sec2c;                  /* 0x02c  tag 0x106 (photometric flag) */
    char        _p030[0x070 - 0x030];
    int         motorola_intel;         /* 0x070  param_1+0xe  (byte order) */
    char        _p074[0x0e8 - 0x074];
    int         Thumbnail_filetype;     /* 0x0e8  param_1+0x1d */
    char        _p0ec[0x100 - 0x0ec];
    size_t      Thumbnail_size;         /* 0x100  param_1[0x20] */
    size_t      Thumbnail_offset;       /* 0x108  param_1[0x21] */
    char       *Thumbnail_data;         /* 0x110  param_1[0x22] */
    unsigned int sections_found;        /* 0x118  param_1+0x23 (bit flags) */
    char        _p11c[0x200 - 0x11c];
    int         read_thumbnail;         /* 0x200  param_1+0x40 */
    char        _p204[0x208 - 0x204];
    int         ifd_nesting_level;      /* 0x208  param_1+0x41 */
    char        _p20c[0x210 - 0x20c];
    int         file_count;             /* 0x210  param_1+0x42 */
    char        _p214[0x218 - 0x214];
    image_info_file_section *file_list; /* 0x218  param_1+0x43 */
} image_info_type;

_Static_assert(offsetof(image_info_type, FileSize)          == 0x018, "FileSize");
_Static_assert(offsetof(image_info_type, FileType)          == 0x020, "FileType");
_Static_assert(offsetof(image_info_type, Height)            == 0x024, "Height");
_Static_assert(offsetof(image_info_type, Width)             == 0x028, "Width");
_Static_assert(offsetof(image_info_type, sec2c)             == 0x02c, "sec2c");
_Static_assert(offsetof(image_info_type, motorola_intel)    == 0x070, "motorola");
_Static_assert(offsetof(image_info_type, Thumbnail_filetype)== 0x0e8, "thumbtype");
_Static_assert(offsetof(image_info_type, Thumbnail_size)    == 0x100, "thumbsize");
_Static_assert(offsetof(image_info_type, Thumbnail_offset)  == 0x108, "thumboff");
_Static_assert(offsetof(image_info_type, Thumbnail_data)    == 0x110, "thumbdata");
_Static_assert(offsetof(image_info_type, sections_found)    == 0x118, "sections");
_Static_assert(offsetof(image_info_type, read_thumbnail)    == 0x200, "readthumb");
_Static_assert(offsetof(image_info_type, ifd_nesting_level) == 0x208, "nesting");
_Static_assert(offsetof(image_info_type, file_count)        == 0x210, "filecount");
_Static_assert(offsetof(image_info_type, file_list)         == 0x218, "filelist");
_Static_assert(sizeof(image_info_file_section)              == 0x018, "section size");

/*
 * Bytes-per-component indexed by TIFF format code (== DAT_005644c0).
 * Index 0 unused; 1..12 are the standard TIFF types; 13 (IFD) treated as 4.
 */
static const int php_tiff_bytes_per_format[] =
    { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4 };

/* ----- forward declarations (stubs/engine defined at end of file) ----- */
void       *safe_emalloc_stub(size_t n, size_t s, size_t extra);
void       *safe_erealloc_stub(void *p, long n, size_t s, size_t extra);
long        php_stream_seek(php_stream *s, long off, int whence);
size_t      php_stream_read(php_stream *s, void *buf, size_t n);
const void *exif_get_tag_table(int section_index);
char       *exif_get_tagname(unsigned tag, char *out, unsigned len,
                             const unsigned short *table);
void        exif_error_docref(const char *ref, image_info_type *I, int type,
                              const char *fmt, ...);
void        exif_thumbnail_build(image_info_type *I);
int         exif_process_IFD_TAG(image_info_type *I, void *dir_entry,
                                 void *offset_base, size_t IFDlength,
                                 size_t displacement, int section_index,
                                 int ReadNextIFD, const void *tag_table);
int         exif_process_IFD_in_TIFF(image_info_type *ImageInfo,
                                     size_t dir_offset, int section_index);

/* ===========================================================================
 * Faithfully reconstructed small closure helpers
 * =========================================================================*/

/* FUN_002aea60: php_ifd_get32s  (reads 4 bytes; high byte sign-extended). */
static unsigned int php_ifd_get32s(const void *p, int motorola)
{
    const unsigned char *b = (const unsigned char *)p;
    if (motorola == 0) {
        return ((unsigned int)(signed char)b[3] << 24) | ((unsigned int)b[2] << 16)
             | ((unsigned int)b[1] << 8)  |  (unsigned int)b[0];
    }
    return ((unsigned int)(signed char)b[0] << 24) | ((unsigned int)b[1] << 16)
         | ((unsigned int)b[2] << 8)  |  (unsigned int)b[3];
}

/* 16-bit reader (inlined in the binary): native LE, or big-endian if motorola. */
static unsigned short php_ifd_get16u(const void *p, int motorola)
{
    const unsigned char *b = (const unsigned char *)p;
    if (motorola == 0)
        return (unsigned short)(b[0] | (b[1] << 8));
    return (unsigned short)((b[0] << 8) | b[1]);
}

/* FUN_002ae9a0: exif_file_sections_add -> returns new section index. */
static int exif_file_sections_add(int *count, image_info_file_section **list,
                                   int type, long size)
{
    int idx = *count;
    image_info_file_section *nl =
        (image_info_file_section *)safe_erealloc_stub(*list, (long)(idx + 1),
                                                       sizeof(image_info_file_section), 0);
    *list = nl;
    nl[idx].type = 0xffff;
    nl[idx].data = NULL;
    nl[idx].size = 0;
    *count = idx + 1;
    nl[idx].type = type;
    nl[idx].data = (size != 0) ? (char *)safe_emalloc_stub(size, 1, 0) : NULL;
    nl[idx].size = size;
    return idx;
}

/* FUN_002add10: exif_file_sections_realloc -> grow section[idx].data. */
static int exif_file_sections_realloc(image_info_type *I, int idx, size_t size)
{
    if (idx < I->file_count) {
        I->file_list[idx].data =
            (char *)safe_erealloc_stub(I->file_list[idx].data, 1, size, 0);
        I->file_list[idx].size = size;
        return 0;
    }
    exif_error_docref(NULL, I, 2, "%s", "Illegal reallocating of undefined file section");
    return -1;
}

/* ===========================================================================
 * TARGET: exif_process_IFD_in_TIFF  (FUN_002b0790)
 *
 * section_index selects the EXIF section/tag-table (7=EXIF,9=GPS,10=Interop,
 * 4=thumbnail IFD).  dir_offset is the file offset of the IFD directory.
 * =========================================================================*/
int exif_process_IFD_in_TIFF(image_info_type *ImageInfo, size_t dir_offset, int section_index)
{
    /* tag_table selected by section_index (only passed through to helpers). */
    const void *tag_table = exif_get_tag_table(section_index);

    /* Monotonic nesting guard (binary: if (level < 0x65) ... else return 0). */
    if (ImageInfo->ifd_nesting_level >= 101)
        return 0;

    if (ImageInfo->FileSize < dir_offset + 2) {
        exif_error_docref(NULL, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)",
            (unsigned)ImageInfo->FileSize, (unsigned)dir_offset);
        return 0;
    }

    /* Add a new section seeded with 2 bytes; read the entry count. */
    int sn = exif_file_sections_add(&ImageInfo->file_count, &ImageInfo->file_list,
                                    0x123, 2);
    php_stream_seek(ImageInfo->infile, dir_offset, SEEK_SET);
    php_stream_read(ImageInfo->infile, ImageInfo->file_list[sn].data, 2);

    int motorola = ImageInfo->motorola_intel;
    unsigned num_entries = php_ifd_get16u(ImageInfo->file_list[sn].data, motorola);

    size_t dir_size = (size_t)(num_entries * 0xc + 6);
    if (dir_size + dir_offset > ImageInfo->FileSize) {
        exif_error_docref(NULL, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)",
            (unsigned)ImageInfo->FileSize, (unsigned)dir_size);
        return 0;
    }

    if (exif_file_sections_realloc(ImageInfo, sn, dir_size) != 0)
        return 0;

    /* Read the whole directory (minus the 2 count bytes already read). */
    php_stream_read(ImageInfo->infile,
                    ImageInfo->file_list[sn].data + 2, dir_size - 2);

    char  *dir_base = ImageInfo->file_list[sn].data;
    motorola        = ImageInfo->motorola_intel;

    /* Next-IFD pointer stored right after the directory entries. */
    unsigned next_ifd = php_ifd_get32s(dir_base + dir_size - 4, motorola);

    int result = 0;
    size_t ifd_size = dir_size;   /* may grow to cover out-of-line values */

    /* ---- First pass: size the IFD and capture inline W/H/photometric ---- */
    for (unsigned i = 0; i < num_entries; i++) {
        unsigned char *entry = (unsigned char *)dir_base + 2 + (size_t)i * 0xc;
        unsigned short tag    = php_ifd_get16u(entry, motorola);
        unsigned short format = php_ifd_get16u(entry + 2, motorola);

        int format_valid = !(format > 0xc && format != 0xd);
        if (!format_valid) {
            char tmp[72];
            exif_error_docref(NULL, ImageInfo, 8,
                "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE",
                tag, exif_get_tagname(tag, tmp, (unsigned)-12, (const unsigned short *)tag_table),
                format);
            /* binary switches to BYTE (size 1); see reconstruction_notes.md */
        }

        int components = (int)php_ifd_get32s(entry + 4, motorola);
        int fmt_size   = format_valid ? php_tiff_bytes_per_format[format] : 1;
        unsigned long byte_count = (unsigned long)components * (unsigned)fmt_size;

        if (byte_count > 4) {
            unsigned value_off = php_ifd_get32s(entry + 8, motorola);
            unsigned long end = (unsigned long)value_off + byte_count;
            if (ifd_size + dir_offset < end && value_off != ifd_size + dir_offset)
                ifd_size = end - dir_offset;
        } else if (format_valid) {
            long val = 0;
            switch (format) {
                case 4: val = (unsigned)php_ifd_get32s(entry + 8, motorola); break;
                case 3: val = (int)(unsigned)php_ifd_get16u(entry + 8, motorola); break;
                case 8: val = (short)php_ifd_get16u(entry + 8, motorola); break;
                case 9: val = (int)php_ifd_get32s(entry + 8, motorola); break;
                default: break;
            }
            if (tag == 0x106) {
                if ((unsigned long)val < 9) {
                    unsigned long bit = 1UL << (val & 0x3f);
                    if (bit & 0x16c) ImageInfo->sec2c = 1;
                    else if (bit & 0x13) ImageInfo->sec2c = 0;
                }
            } else if (tag == 0x100 || tag == 0xa002) {
                ImageInfo->Width = (int)val;
            } else if (tag == 0x101 || tag == 0xa003) {
                ImageInfo->Height = (int)val;
            }
        }
    }

    /* ---- Bounds against file size; grow+read remainder if needed ---- */
    if (ImageInfo->FileSize < dir_offset + ImageInfo->file_list[sn].size) {
        exif_error_docref(NULL, ImageInfo, 2,
            "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)",
            (unsigned)ImageInfo->FileSize, (unsigned)ifd_size);
        goto done;
    }
    if (dir_size < ifd_size) {
        if (ImageInfo->FileSize < ifd_size + dir_offset) {
            exif_error_docref(NULL, ImageInfo, 2,
                "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)",
                (unsigned)ImageInfo->FileSize, (unsigned)dir_offset, (unsigned)ifd_size);
            goto done;
        }
        if (exif_file_sections_realloc(ImageInfo, sn, ifd_size) != 0)
            return 0;
        php_stream_read(ImageInfo->infile,
                        ImageInfo->file_list[sn].data + dir_size, ifd_size - dir_size);
        dir_base = ImageInfo->file_list[sn].data;
        motorola = ImageInfo->motorola_intel;
    }

    /* ---- Second pass: recurse sub-IFDs or hand each tag to IFD_TAG ---- */
    for (unsigned i = 0; i < num_entries; i++) {
        unsigned char *entry = (unsigned char *)dir_base + 2 + (size_t)i * 0xc;
        unsigned short tag    = php_ifd_get16u(entry, motorola);

        if (tag == 0x8769 || tag == 0xa005 || tag == 0x8825 || tag == 0x14a) {
            int sub;
            switch (tag) {
                case 0x8769: ImageInfo->sections_found |= 0x80;  sub = 7;  break;
                case 0xa005: ImageInfo->sections_found |= 0x400; sub = 10; break;
                case 0x8825: ImageInfo->sections_found |= 0x200; sub = 9;  break;
                default:     ImageInfo->sections_found |= 0x10;  sub = 4;  break; /* 0x14a */
            }
            unsigned sub_offset = php_ifd_get32s(entry + 8, motorola);
            ImageInfo->ifd_nesting_level++;
            exif_process_IFD_in_TIFF(ImageInfo, sub_offset, sub);

            /* SubIFD (0x14a) thumbnail extraction (binary LAB_002b0ea7). */
            if (tag == 0x14a && section_index != 4 &&
                ImageInfo->Thumbnail_filetype != 0 &&
                ImageInfo->Thumbnail_size != 0 && ImageInfo->Thumbnail_offset != 0 &&
                ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_data == NULL) {
                ImageInfo->Thumbnail_data =
                    (char *)safe_emalloc_stub(ImageInfo->Thumbnail_size, 1, 0);
                php_stream_seek(ImageInfo->infile, ImageInfo->Thumbnail_offset, SEEK_SET);
                size_t got = php_stream_read(ImageInfo->infile,
                                             ImageInfo->Thumbnail_data,
                                             ImageInfo->Thumbnail_size);
                if (got < ImageInfo->Thumbnail_size)
                    exif_error_docref(NULL, ImageInfo, 2, "%s", "");
                if (ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_offset != 0)
                    exif_thumbnail_build(ImageInfo);
            }
        } else {
            if (exif_process_IFD_TAG(ImageInfo, entry,
                                     dir_base - dir_offset, ifd_size,
                                     0, section_index, 0, tag_table) == 0)
                return 0;
        }
    }

    /* ---- Chain to next IFD (its thumbnail) + extract thumbnail ---- */
    if (next_ifd != 0 && section_index != 4) {
        ImageInfo->ifd_nesting_level++;
        exif_process_IFD_in_TIFF(ImageInfo, next_ifd, 4);

        if (ImageInfo->Thumbnail_data == NULL &&
            ImageInfo->Thumbnail_offset != 0 && ImageInfo->Thumbnail_size != 0 &&
            ImageInfo->read_thumbnail != 0) {
            /*
             * MEMORY-UNSAFE OPERATION (preserved exactly as in the binary):
             * Thumbnail_size and Thumbnail_offset are attacker-controlled TIFF
             * tag values. Unlike the JPEG-path sibling (exif_process_IFD_in_JPEG),
             * this TIFF path performs NO upper-bound check on size (no `size<=0xffff`)
             * and NO `offset+size <= filesize` pre-check before seeking/reading.
             */
            ImageInfo->Thumbnail_data =
                (char *)safe_emalloc_stub(ImageInfo->Thumbnail_size, 1, 0);
            php_stream_seek(ImageInfo->infile, ImageInfo->Thumbnail_offset, SEEK_SET);
            size_t got = php_stream_read(ImageInfo->infile,
                                         ImageInfo->Thumbnail_data,
                                         ImageInfo->Thumbnail_size);
            if (got < ImageInfo->Thumbnail_size)
                exif_error_docref(NULL, ImageInfo, 2, "%s",
                                  "Thumbnail goes IFD boundary or end of file reached");
            if (ImageInfo->read_thumbnail != 0 && ImageInfo->Thumbnail_offset != 0)
                exif_thumbnail_build(ImageInfo);
        }
    }
    result = 1;

done:
    return result;
}

/* ===========================================================================
 * STUBS — deep-closure and engine routines (see reconstruction_notes.md).
 * They keep the target compilable and behaviourally coherent; they do NOT
 * implement the real logic and do NOT change the target's control/data flow.
 * =========================================================================*/

/*STUB*/ void *safe_emalloc_stub(size_t n, size_t s, size_t extra)
{ return malloc(n * s + extra); }

/*STUB*/ void *safe_erealloc_stub(void *p, long n, size_t s, size_t extra)
{ return realloc(p, (size_t)n * s + extra); }

/*STUB*/ long  php_stream_seek(php_stream *s, long off, int whence)
{ (void)s; (void)off; (void)whence; return 0; }

/*STUB*/ size_t php_stream_read(php_stream *s, void *buf, size_t n)
{ (void)s; if (buf && n) memset(buf, 0, n); return n; }

/*STUB*/ const void *exif_get_tag_table(int section_index)
{ (void)section_index; return NULL; }

/*STUB: FUN_002ad1b0 exif_get_tagname */
/*STUB*/ char *exif_get_tagname(unsigned tag, char *out, unsigned len,
                                const unsigned short *table)
{ (void)tag; (void)len; (void)table; if (out) out[0] = '\0'; return out ? out : (char *)""; }

/*STUB: FUN_002ad360 exif_error_docref (variadic logger) */
/*STUB*/ void exif_error_docref(const char *ref, image_info_type *I, int type,
                                const char *fmt, ...)
{ (void)ref; (void)I; (void)type; (void)fmt; /* silent: no engine error sink */ }

/*STUB: FUN_002adde0 exif_thumbnail (build from tag strips) */
/*STUB*/ void exif_thumbnail_build(image_info_type *I) { (void)I; }

/*STUB: FUN_002af430 exif_process_IFD_TAG — large; faithful decomp in ghidra/ */
/*STUB*/ int exif_process_IFD_TAG(image_info_type *I, void *dir_entry,
                                  void *offset_base, size_t IFDlength,
                                  size_t displacement, int section_index,
                                  int ReadNextIFD, const void *tag_table)
{ (void)I; (void)dir_entry; (void)offset_base; (void)IFDlength; (void)displacement;
  (void)section_index; (void)ReadNextIFD; (void)tag_table; return 1; }

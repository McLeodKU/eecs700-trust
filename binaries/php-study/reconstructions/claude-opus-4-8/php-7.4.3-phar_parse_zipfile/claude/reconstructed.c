/*
 * BugSpray Q1 reconstruction  (PHP 7.4.3 phar extension, era apache2-study 2.4.43)
 * Target: phar_parse_zipfile  (FUN_00112d10 @ 0x00112d10)
 *
 * Independent, coherent, compilable reconstruction of the target function plus
 * the minimal closure it needs. Reconstructed from the binary and Ghidra's
 * decompilation (see ../ghidra/decompiled.c). Control flow, data flow, integer
 * widths/signedness, buffer sizes and all memory-handling behaviour are
 * preserved exactly as the binary performs them. Nothing is "fixed".
 *
 * Compile (library / slice object, no engine link required):
 *     gcc   -c -std=gnu11 -Wall -Wextra reconstructed.c -o reconstructed.o
 *     clang -c -std=gnu11 -Wall -Wextra reconstructed.c -o reconstructed.o
 *
 * Engine / libc helpers that the slice calls are declared extern and left
 * UNRESOLVED (compile-only validation); see reconstruction_notes.md.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ */
/* Opaque engine handle types (only used through pointers / stubs).    */
/* ------------------------------------------------------------------ */
typedef void php_stream;
typedef void zend_string;
typedef struct { void *ptr; uint32_t u1; uint32_t u2; } zval;   /* 16 bytes */

/*
 * phar_archive_data is accessed in the binary through raw offsets off an
 * 0x148-byte (328) allocation.  To preserve the exact layout observed in the
 * binary we keep that byte-addressed view instead of inventing named fields;
 * the index/offset expressions mirror Ghidra 1:1 (arch is uint64_t*, so
 * arch[9] == byte offset 0x48, arch[0x25] == 0x128, etc.).
 */
#define PHAR_ARCHIVE_SIZE 0x148

/* ------------------------------------------------------------------ */
/* PKZIP "central directory file header" as read from the archive.     */
/* 46 (0x2e) bytes, little-endian on-disk layout, read verbatim.       */
/* ------------------------------------------------------------------ */
#pragma pack(push, 1)
typedef struct {
    uint32_t sig;              /* 0x00 0x02014b50                     */
    uint16_t version_madeby;   /* 0x04                                */
    uint16_t version_needed;   /* 0x06                                */
    uint16_t flags;            /* 0x08 bit0 = encrypted               */
    uint16_t method;           /* 0x0a compression method             */
    uint16_t mtime;            /* 0x0c dos time                       */
    uint16_t mdate;            /* 0x0e dos date                       */
    uint32_t crc32;            /* 0x10                                */
    uint32_t compsize;         /* 0x14 compressed size                */
    uint32_t uncompsize;       /* 0x18 uncompressed size              */
    uint16_t filename_len;     /* 0x1c                                */
    uint16_t extra_len;        /* 0x1e                                */
    uint16_t comment_len;      /* 0x20                                */
    uint16_t disk_start;       /* 0x22                                */
    uint16_t int_attr;         /* 0x24                                */
    uint32_t ext_attr;         /* 0x26                                */
    uint32_t offset;           /* 0x2a relative offset of local hdr   */
} zip_cdir_file;               /* == 0x2e bytes                       */
#pragma pack(pop)
_Static_assert(sizeof(zip_cdir_file) == 0x2e, "central dir header must be 46 bytes");

/* ------------------------------------------------------------------ */
/* Reconstructed phar_entry_info built on the stack per file.          */
/* Only the fields the slice populates are modelled; offsets are not   */
/* byte-exact to the engine struct (this local is consumed only via    */
/* the application callees, which we stub).                            */
/* ------------------------------------------------------------------ */
typedef struct {
    uint32_t uncompressed_filesize;   /* uStack_11158 */
    uint32_t timestamp;               /* uStack_11154 */
    uint32_t compressed_filesize;     /* uStack_11150 */
    uint32_t crc32;                   /* uStack_1114c */
    uint32_t flags;                   /* uStack_11148 (perm/mode bits) */
    uint32_t pad0;                    /* uStack_11120 */
    long     offset_abs;              /* lStack_11118 */
    long     offset;                  /* lStack_11110 */
    uint64_t header_offset;           /* uStack_11108 (local header off) */
    uint32_t filename_len;            /* uStack_1112c */
    uint8_t *filename;                /* pbStack_11128 */
    int      index;                   /* iStack_110bc */
    uint16_t is_dir_etc;              /* uStack_110b6 (flag word) */
    void    *phar;                    /* puStack_110e0 */
} phar_entry_info;

/* ------------------------------------------------------------------ */
/* Globals referenced by the slice (engine state).                     */
/* ------------------------------------------------------------------ */
extern int      DAT_001442c4;    /* PHAR_G(persist) flag */
extern uint8_t  DAT_00144238;    /* phar fname map (HashTable) */
extern uint8_t  DAT_00144278;    /* phar alias map (HashTable) */

/* ------------------------------------------------------------------ */
/* Engine / libc helpers (extern, unresolved for compile-only build).  */
/* ------------------------------------------------------------------ */
extern long   _php_stream_tell(php_stream *s);
extern int    _php_stream_seek(php_stream *s, long off, int whence);
extern long   _php_stream_read(php_stream *s, void *buf, size_t n);
extern long   _php_stream_write(long s, const void *buf, size_t n);
extern void   _php_stream_free(php_stream *s, int flags);
extern long   _php_stream_fopen_tmpfile(int dummy);
extern long   _php_stream_copy_to_stream_ex(php_stream *src, long dst, size_t n, void *out);

extern void   zend_spprintf(void *pbuf, size_t max, const char *fmt, ...);
extern void  *_ecalloc(void);                 /* arg count lost by decompiler */
extern void  *__zend_calloc(size_t n, size_t size);
extern void  *_emalloc();                      /* variadic in decompiler view */
extern void  *__zend_malloc(size_t size);
extern void   _efree();                        /* arg lost by decompiler */
extern void   free(void *p);
extern char  *_estrndup(const void *s, long n);
extern char  *zend_strndup();

extern void   _zend_hash_init(void *ht, uint32_t n, void *dtor, int persistent);
extern void   zend_hash_destroy(void *ht);
extern long   zend_hash_str_find(void *ht, const char *s, size_t len);
extern void   zend_hash_str_add(void *ht, void *key, long keylen, void *val);
extern long   zend_hash_str_del(void *ht, void *key, uint32_t keylen);
extern void   zval_ptr_dtor(void *z);

/* ------------------------------------------------------------------ */
/* Application-defined closure members.                                */
/* ------------------------------------------------------------------ */
/* FUN_00122ab0 : phar manifest-entry hash destructor (passed by addr). */
void phar_zip_entry_dtor(uint64_t *p);                 /* defined below  */
/* FUN_00122d10 : phar_parse_metadata(char **buf, zval *meta[, len]).    */
int  phar_parse_metadata(uint8_t **buffer, zval *metadata);
/* FUN_0010d9f0 : add parent "virtual directory" entries for a path.     */
void phar_add_virtual_dirs(uint64_t *phar, uint8_t *path, size_t path_len);
/* FUN_0010ce40 : verify archive signature (stub - large, see notes).    */
int  phar_verify_signature(long fp, uint64_t end_of_phar, uint32_t sig_type,
                           long *sig, size_t sig_len, const char *fname,
                           void *signature_out, time_t *crc_out, void **error);
/* FUN_0010bc50 : drop stale fname->phar registry mapping for an alias.  */
int  phar_drop_alias(uint64_t *phar);

/* Unrecovered jump table @0x113360 (dispatch on compression method):    */
/* Ghidra could not recover it; it continues entry processing / manifest */
/* insertion. Modelled as a documented stub (see reconstruction_notes).  */
extern uint64_t phar_zip_dispatch_compression(uint64_t *phar,
                                              phar_entry_info *entry);

/* ================================================================== */
/* TARGET: phar_parse_zipfile (FUN_00112d10)                           */
/*                                                                     */
/*   fp        - php_stream* of the opened archive            (param_1) */
/*   fname     - archive path string                          (param_2) */
/*   fname_len - length of fname                              (param_3) */
/*   alias     - requested alias (or NULL)                    (param_4) */
/*   alias_len - length of alias (0 => derive from fname)     (param_5) */
/*   pphar     - out: resulting phar_archive_data*            (param_6) */
/*   error     - out: allocated error string                  (param_7) */
/* Returns 0 on success, (ulong)-1 (0xffffffff) on failure.            */
/* ================================================================== */
uint64_t phar_parse_zipfile(php_stream *fp, const char *fname, long fname_len,
                            const void *alias, long alias_len,
                            uint64_t **pphar, void **error)
{
    /* Stack search buffer: 65576 (0x10028) bytes, exactly as the binary. */
    uint8_t  buf[65576];
    phar_entry_info entry;
    zip_cdir_file   cdir;                 /* 46-byte central-dir header   */
    uint8_t *locomment = NULL;            /* puStack_111a8 (comment ptr)  */
    uint8_t  nu_extra[16];                /* auStack_110a4 region         */
    uint8_t  extra_hdr[4];                /* cStack_110a8..               */

    uint64_t *arch;                       /* __ptr : phar_archive_data*   */
    uint32_t  ret = (uint32_t)-1;
    long      read_n;
    uint8_t  *p;
    long      request;                    /* puVar10 : read request size  */
    uint16_t  num_entries;                /* uVar5 : total CD entries     */
    uint16_t  comment_len;                /* uVar6 : zip comment length   */
    uint32_t  cdir_offset;                /* uVar27 : CD start offset     */

    /* zero the on-stack entry scratch (21 * 16 bytes in the binary). */
    memset(&entry, 0, sizeof(entry));

    /* ---- Locate the End Of Central Directory (EOCD) record. ---- */
    request = _php_stream_tell(fp);
    if ((unsigned long)request < 0x10017UL) {
        _php_stream_seek(fp, 0, 0 /*SEEK_SET*/);
    } else {
        /* seek to (size - 0x10016) from end: 0xfffffffffffeffea == -0x10016 */
        if (_php_stream_seek(fp, (long)0xfffffffffffeffeaUL, 2 /*SEEK_END*/) == -1) {
            _php_stream_free(fp, 3);
            if (error) {
                zend_spprintf(error, 0x1000,
                    "phar error: unable to search for end of central directory in zip-based phar \"%s\"",
                    fname);
                ret = (uint32_t)-1;
                goto done;
            }
            goto fail_plain;
        }
        request = 0x10016;
    }

    read_n = _php_stream_read(fp, buf, (size_t)request);
    p = buf;
    if (read_n == 0) {
        _php_stream_free(fp, 3);
        if (error) {
            zend_spprintf(error, 0x1000,
                "phar error: unable to read in data to search for end of central directory in zip-based phar \"%s\"",
                fname);
            ret = (uint32_t)-1;
            goto done;
        }
        goto fail_plain;
    }

    /* Scan for the EOCD signature PK\x05\x06 (0x06054b50) that still has the
     * full 22-byte record inside the buffer. Mirrors the binary's do/while. */
    for (;;) {
        p = memchr(p + 1, 0x50, (size_t)(request - ((p + 1) - buf)));
        if (p == NULL) {
            _php_stream_free(fp, 3);
            if (error == NULL) goto fail_plain;
            zend_spprintf(error, 0x1000,
                "phar error: end of central directory not found in zip-based phar \"%s\"",
                fname);
            ret = (uint32_t)-1;
            goto done;
        }
        if (((p - buf) + 0x16) <= request &&
            *(int16_t *)(p + 1) == 0x054b && p[3] == 0x06)
            break;
    }

    ret = 0;
    num_entries = *(uint16_t *)(p + 10);
    cdir_offset = *(uint32_t *)(p + 0x10);
    comment_len = *(uint16_t *)(p + 0x14);

    /* Reject split/multi-disk archives (disk number fields must be 0). */
    if (!(p[5] == 0 && p[7] == 0 && p[6] == 0 && p[4] == 0)) {
        _php_stream_free(fp, 3);
        if (error) {
            zend_spprintf(error, 0x1000,
                "phar error: split archives spanning multiple zips cannot be processed in zip-based phar \"%s\"",
                fname);
            ret = (uint32_t)-1;
            goto done;
        }
        goto fail_plain;
    }

    /* conflicting entry counts in EOCD. */
    if (*(uint16_t *)(p + 8) != num_entries) {
        if (error)
            zend_spprintf(error, 0x1000,
                "phar error: corrupt zip archive, conflicting file count in end of central directory record in zip-based phar \"%s\"",
                fname);
        _php_stream_free(fp, 3);
        ret = (uint32_t)-1;
        goto done;
    }

    /* Allocate phar_archive_data (0x148 bytes), persistent or request pool. */
    if (DAT_001442c4 == 0)
        arch = (uint64_t *)_ecalloc();
    else
        arch = (uint64_t *)__zend_calloc(1, PHAR_ARCHIVE_SIZE);
    *((uint8_t *)arch + 0x141) =
        (*((uint8_t *)arch + 0x141) & 0xfe) | ((uint8_t)DAT_001442c4 & 1);

    /* ---- Archive comment -> metadata. ---- */
    if (comment_len == 0) {
        *(uint32_t *)(arch + 0x26) = 0;
    } else {
        uint64_t clen = comment_len;
        locomment = p + 0x16;
        if (clen != (uint64_t)((long)request - ((locomment - buf)))) {
            if (error)
                zend_spprintf(error, 0x1000,
                    "phar error: corrupt zip archive, zip file comment truncated in zip-based phar \"%s\"",
                    fname);
            _php_stream_free(fp, 3);
            if ((*((uint8_t *)arch + 0x141) & 1) == 0) { _efree(); ret = (uint32_t)-1; }
            else { free(arch); ret = (uint32_t)-1; }
            goto done;
        }
        *(uint32_t *)(arch + 0x27) = comment_len;
        if (phar_parse_metadata(&locomment, (zval *)(arch + 0x25)) == -1) {
            /* metadata parse failed -> keep raw comment as a zend_string. */
            uint8_t *cur = locomment;
            uint32_t *zs;
            *(uint32_t *)(arch + 0x27) = 0;
            if ((*((uint8_t *)arch + 0x141) & 1) == 0) {
                zs = (uint32_t *)_emalloc();            /* clen+0x20 & ~7 */
                zs[0] = 1; zs[1] = 6;
            } else {
                zs = (uint32_t *)__zend_malloc((clen + 0x20) & ~(uint64_t)7);
                zs[0] = 1; zs[1] = 0x86;
            }
            *(uint64_t *)(zs + 2) = 0;
            *(uint64_t *)(zs + 4) = clen;
            memcpy(zs + 6, cur, clen);
            *((uint8_t *)zs + clen + 0x18) = 0;
            arch[0x25] = (uint64_t)zs;
            *(uint32_t *)(arch + 0x26) = 0x106;
        }
    }

    /* ---- Record archive filename + extension split. ---- */
    {
        char *dup, *slash, *dot;
        if ((*((uint8_t *)arch + 0x141) & 1) == 0)
            dup = _estrndup(fname, fname_len);
        else
            dup = zend_strndup(fname, fname_len);
        arch[0] = (uint64_t)dup;
        *((uint8_t *)(arch + 0x28)) |= 0x20;
        *(uint32_t *)(arch + 1) = (uint32_t)fname_len;
        slash = strrchr(dup, '/');
        if (slash) {
            size_t n = (size_t)((dup + fname_len) - slash);
            dot = memchr(slash, '.', n);
            arch[2] = (uint64_t)dot;
            if (dot == slash) {
                dot = memchr(dot + 1, '.', n - 1);
                arch[2] = (uint64_t)dot;
            }
            if (dot)
                *(int *)(arch + 3) = (int)(long)(dup + fname_len) - (int)(long)dot;
        }
    }

    /* ---- Seek to central directory, init manifest / mounted / virtual-dir hashes. ---- */
    _php_stream_seek(fp, (long)cdir_offset, 0);
    {
        uint64_t *manifest = arch + 9;
        uint64_t *mounted  = arch + 0x17;
        uint64_t *vdir     = arch + 0x10;
        int persistent = *((uint8_t *)arch + 0x141) & 1;

        _zend_hash_init(manifest, num_entries, phar_zip_entry_dtor, persistent);
        _zend_hash_init(mounted, 5, NULL, persistent);
        _zend_hash_init(vdir, (uint32_t)num_entries + (uint32_t)num_entries, NULL, persistent);

        entry.pad0 = 0;
        entry.is_dir_etc = (uint16_t)(((persistent & 1) << 8) | 0x80 | (entry.is_dir_etc & 0xfe7f));
        entry.phar = arch;

        if (num_entries == 0) {
            long found;
            arch[0x20] = (uint64_t)fp;
            found = zend_hash_str_find(manifest, ".phar/stub.php", 0xe);
            {
                uint8_t tmp[64];
                *(uint32_t *)(tmp + 0x10) = 0xe;          /* tm_hour slot reuse */
                *((uint8_t *)(arch + 0x28)) =
                    (*((uint8_t *)(arch + 0x28)) & 0x7f) | ((found == 0) << 7);
                *(uint64_t *)tmp = (uint64_t)arch;
                zend_hash_str_add(&DAT_00144238, (void *)arch[0], fname_len, tmp);
            }
        } else {
            int i = 0;
            do {
                long entry_off = _php_stream_tell(fp);
                long got = _php_stream_read(fp, &cdir, 0x2e);
                if (got != 0x2e) {
                    goto entry_truncated;
                }
                if (cdir.sig != 0x02014b50) {
                    goto entry_badsig;
                }
                if (entry.is_dir_etc & 0x100)
                    entry.index = i;

                entry.compressed_filesize   = cdir.compsize;
                entry.uncompressed_filesize = cdir.uncompsize;
                entry.crc32                 = cdir.crc32;

                /* DOS date/time -> unix time via localtime_r/mktime. */
                {
                    uint32_t t = cdir.mtime, d = cdir.mdate;
                    time_t now = time(NULL);
                    struct tm tmv;
                    struct tm *tp = localtime_r(&now, &tmv);
                    tp->tm_mday = (int)(d & 0x1f);
                    tp->tm_year = ((int)d >> 9) + 0x50;
                    tp->tm_mon  = (((int)d >> 5) & 0xf) - 1;
                    tp->tm_hour = (int)t >> 11;
                    tp->tm_sec  = (int)(t * 2) & 0x3e;
                    tp->tm_min  = ((int)t >> 5) & 0x3f;
                    entry.timestamp = (uint32_t)mktime(tp);
                }
                entry.flags = 0x1b6;                       /* 0666 */
                entry.header_offset = cdir.offset;
                entry.offset_abs = (long)(cdir.extra_len + (uint64_t)cdir.offset
                                          + 0x1e + cdir.filename_len);
                entry.offset = entry.offset_abs;

                if (cdir.flags & 1) {
                    goto entry_encrypted;
                }
                if (cdir.filename_len == 0) {
                    goto entry_stdin;
                }

                entry.filename_len = cdir.filename_len;
                if ((entry.is_dir_etc & 0x100) == 0)
                    entry.filename = (uint8_t *)_emalloc();   /* filename_len+1 */
                else
                    entry.filename = (uint8_t *)__zend_malloc(entry.filename_len + 1);

                {
                    uint64_t want = entry.filename_len;
                    uint64_t gotf = (uint64_t)_php_stream_read(fp, entry.filename, want);
                    if (want != gotf) {
                        if ((entry.is_dir_etc & 0x100) == 0) _efree();
                        else free(entry.filename);
                        goto entry_fname_trunc;
                    }
                }
                /* NUL terminate at [filename_len]; inspect last char [len-1]. */
                entry.filename[entry.filename_len] = 0;
                if (entry.filename[entry.filename_len - 1] == '/') {
                    entry.is_dir_etc |= 8;
                    if (entry.filename_len > 1)
                        entry.filename_len -= 1;
                    entry.flags |= 0x1ff;
                } else {
                    entry.is_dir_etc &= 0xfff7;
                }

                /* ".phar/signature.bin" => signature entry handling. */
                if (entry.filename_len == 0x13 &&
                    memcmp(entry.filename, ".phar/signature.bin", 0x13) == 0) {
                    long tmpfp;
                    uint32_t *sig;
                    uint64_t gots;
                    int vret;
                    uint32_t sig_type;
                    time_t crc_hold;

                    _php_stream_tell(fp);
                    if ((entry.is_dir_etc & 0x100) == 0) _efree();
                    else free(entry.filename);

                    tmpfp = _php_stream_fopen_tmpfile(0);
                    if (tmpfp == 0) {
                        if (error == NULL) goto entry_cleanup_noerr;
                        zend_spprintf(error, 0x1000,
                            "phar error: %s in zip-based phar \"%s\"",
                            "couldn't open temporary file", (void *)arch[0]);
                        goto entry_cleanup_err;
                    }
                    _php_stream_seek(fp, 0, 0);
                    _php_stream_copy_to_stream_ex(fp, tmpfp, entry.header_offset, 0);
                    _php_stream_seek(fp, (long)cdir_offset, 0);
                    _php_stream_copy_to_stream_ex(fp, tmpfp, entry_off - (long)cdir_offset, 0);
                    if (locomment)
                        _php_stream_write(tmpfp, locomment, comment_len);
                    _php_stream_seek(fp,
                        (long)(cdir.extra_len + 0x1e + entry.filename_len + entry.header_offset),
                        0);

                    sig = (uint32_t *)_emalloc(/*entry.uncompressed_filesize*/);
                    gots = (uint64_t)_php_stream_read(fp, sig, entry.uncompressed_filesize);
                    if (entry.uncompressed_filesize != gots || gots < 9) {
                        _php_stream_free((php_stream *)tmpfp, 3);
                        _efree(/*sig*/);
                        if (error == NULL) goto entry_cleanup_noerr_free;
                        zend_spprintf(error, 0x1000,
                            "phar error: %s in zip-based phar \"%s\"",
                            "signature cannot be read", (void *)arch[0]);
                        goto entry_cleanup_err;
                    }
                    sig_type = sig[0];
                    *(uint32_t *)((uint8_t *)arch + 0x114) = sig_type;
                    vret = phar_verify_signature(tmpfp, (uint64_t)_php_stream_tell((php_stream *)tmpfp),
                                                 sig_type, (long *)(sig + 2),
                                                 entry.uncompressed_filesize - 8, fname,
                                                 (void *)(arch + 0x24), &crc_hold, error);
                    if (vret == -1) {
                        _efree(/*sig*/);
                        _php_stream_free((php_stream *)tmpfp, 3);
                        /* (error-string marshalling omitted - see notes) */
                        goto fail_plain;
                    }
                    *(int *)(arch + 0x23) = (int)crc_hold;
                    _php_stream_free((php_stream *)tmpfp, 3);
                    _efree(/*sig*/);
                    if (i != num_entries - 1) {
                        if (error == NULL) goto entry_cleanup_noerr;
                        zend_spprintf(error, 0x1000,
                            "phar error: %s in zip-based phar \"%s\"",
                            "entries exist after signature, invalid phar", (void *)arch[0]);
                        goto entry_cleanup_err;
                    }
                    i = i + 1;
                    continue;
                }

                /* Normal entry: register virtual dirs, process extra fields. */
                phar_add_virtual_dirs(arch, entry.filename, entry.filename_len);
                if (!(cdir.extra_len == 0)) {
                    long base = _php_stream_tell(fp);
                    uint32_t ef_remaining = cdir.extra_len;
                    /* extra-field walk @0x113a52 */
                    for (;;) {
                        long g = _php_stream_read(fp, extra_hdr, 4);
                        if (g != 4) goto entry_extra_bad;
                        {
                            uint16_t ef_size = (uint16_t)((extra_hdr[3] << 8) | extra_hdr[2]);
                            if (extra_hdr[0] == 'n' && extra_hdr[1] == 'u') {
                                long g2 = _php_stream_read(fp, nu_extra, 0xe);
                                ef_remaining = (ef_remaining - 4) - (uint32_t)g2;
                                if (g2 != 0xe) goto entry_extra_bad;
                                if (ef_size > 0xe)
                                    _php_stream_seek(fp, (long)(ef_size - 2), 1);
                                /* permission bits from the "new unix" extra */
                                entry.flags = (uint32_t)(((nu_extra[/*cStack_1109f*/ 11] & 1) << 8)
                                               | nu_extra[/*bStack_110a0*/ 10]
                                               | (entry.flags & 0xf000));
                            } else {
                                _php_stream_seek(fp, (long)ef_size, 1);
                                ef_remaining = ef_remaining + (uint32_t)(-4 - (int)ef_size);
                            }
                        }
                        if ((int16_t)ef_remaining == 0) break;
                    }
                    _php_stream_seek(fp, (long)(cdir.extra_len + base), 0);
                }

                /* compression dispatch (unrecovered jump table @0x113360). */
                if (cdir.method < 99) {
                    /* dispatches by method; sets up (de)compression + inserts
                     * the entry into the manifest. Modelled as stub. */
                    (void)phar_zip_dispatch_compression(arch, &entry);
                    i = i + 1;
                    continue;
                }
                /* unsupported method -> error path */
                goto entry_badmethod;

            } while ((uint16_t)i < num_entries);

            arch[0x20] = (uint64_t)fp;
            {
                long found = zend_hash_str_find(manifest, ".phar/stub.php", 0xe);
                uint8_t tmp[64];
                *(uint32_t *)(tmp + 0x10) = 0xe;
                *((uint8_t *)(arch + 0x28)) =
                    (*((uint8_t *)(arch + 0x28)) & 0x7f) | ((found == 0) << 7);
                *(uint64_t *)tmp = (uint64_t)arch;
                zend_hash_str_add(&DAT_00144238, (void *)arch[0], fname_len, tmp);
            }
        }

        /* ---- Finalise alias. ---- */
        if (alias_len == 0) {
            uint64_t a;
            if ((*((uint8_t *)arch + 0x141) & 1) == 0)
                a = (uint64_t)_estrndup((void *)arch[0], fname_len);
            else
                a = (uint64_t)zend_strndup();
            arch[4] = a;
            *(uint32_t *)(arch + 5) = (uint32_t)fname_len;
        } else {
            long *existing = (long *)zend_hash_str_find(&DAT_00144278, (char *)alias, alias_len);
            if (existing && *existing && phar_drop_alias((uint64_t *)*existing) != 0) {
                if (error)
                    zend_spprintf(error, 0x1000,
                        "phar error: Unable to add zip-based phar \"%s\" with explicit alias, alias is already in use",
                        fname);
                zend_hash_str_del(&DAT_00144238, (void *)arch[0], fname_len);
                goto fail_plain;
            }
            {
                uint8_t tmp[64];
                *(uint32_t *)(tmp + 0x10) = 0xe;
                *(uint64_t *)tmp = (uint64_t)arch;
                zend_hash_str_add(&DAT_00144278, 0, *(uint32_t *)(arch + 5), tmp);
            }
            {
                uint64_t a;
                if ((*((uint8_t *)arch + 0x141) & 1) == 0)
                    a = (uint64_t)_estrndup(alias, alias_len);
                else
                    a = (uint64_t)zend_strndup();
                arch[4] = a;
                *(uint32_t *)(arch + 5) = (uint32_t)alias_len;
            }
        }

        *((uint8_t *)(arch + 0x28)) |= 1;
        if (pphar)
            *pphar = arch;
        goto done;

        /* ---- per-entry error / cleanup joins (preserve binary order) ---- */
    entry_truncated:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "unable to read central directory entry, truncated", (void *)arch[0]);
        goto arch_free;
    entry_badsig:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "corrupted central directory entry, no magic signature", (void *)arch[0]);
        goto arch_free;
    entry_encrypted:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "Cannot process encrypted zip files", (void *)arch[0]);
        goto arch_free;
    entry_stdin:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "Cannot process zips created from stdin (zero-length filename)", (void *)arch[0]);
        goto arch_free;
    entry_fname_trunc:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "unable to read in filename from central directory, truncated", (void *)arch[0]);
        goto arch_free;
    entry_extra_bad:
        if ((entry.is_dir_etc & 0x100) == 0) _efree(); else free(entry.filename);
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "Unable to process extra field header for file in central directory", (void *)arch[0]);
        goto arch_free;
    entry_badmethod:
        if ((entry.is_dir_etc & 0x100) == 0) _efree(); else free(entry.filename);
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        if (error) zend_spprintf(error, 0x1000, "phar error: %s in zip-based phar \"%s\"",
                                 "unsupported compression method (unknown) used in this zip", (void *)arch[0]);
        goto arch_free;
    entry_cleanup_noerr_free:
    entry_cleanup_noerr:
    entry_cleanup_err:
        zend_hash_destroy(manifest);  *(uint32_t *)(arch + 10)   = 8;
        zend_hash_destroy(mounted);   *(uint32_t *)(arch + 0x18) = 8;
        zend_hash_destroy(vdir);      *(uint32_t *)(arch + 0x11) = 8;
        _php_stream_free(fp, 3);
        zval_ptr_dtor(arch + 0x25);
        if (arch[0x24] != 0) _efree();
        goto arch_free;
    }

arch_free:
    {
        void *fn = (void *)arch[0];
        if ((*((uint8_t *)arch + 0x141) & 1) == 0) _efree(); else free(fn);
        if ((void *)arch[4] != NULL) {
            if ((*((uint8_t *)arch + 0x141) & 1) == 0) _efree(); else free((void *)arch[4]);
        }
        if ((*((uint8_t *)arch + 0x141) & 1) != 0) { free(arch); ret = (uint32_t)-1; goto done; }
    }
    _efree();
fail_plain:
    ret = (uint32_t)-1;
done:
    return (uint64_t)ret;
}


/* ================================================================== */
/* CLOSURE reconstruction                                              */
/* ================================================================== */

/* FUN_0010d9f0 : phar_add_virtual_dirs - for every parent directory of
 * `path`, insert an empty element into the phar's virtual-dir hash
 * (arch + 0x10, byte offset 0x80). Reconstructed faithfully. */
extern long zend_hash_add_empty_element(void *ht, void *key);
extern zend_string *(*_zend_string_init_interned)(const char *s, size_t len, int persistent);

void phar_add_virtual_dirs(uint64_t *phar, uint8_t *path, size_t path_len)
{
    long added;
    uint32_t *zs;
    uint8_t *q;
    for (;;) {
        if (path_len == 0) return;
        q = path + (path_len - 1);
        while (1) {
            if (q < path) return;
            if (*q == '/') break;
            q = q - 1;
        }
        path_len = (size_t)(q - path);
        if (path_len == 0) return;

        if ((*((uint8_t *)phar + 0x84) & 0x80) == 0) {
            zs = (uint32_t *)_emalloc((path_len + 0x20) & ~(uint64_t)7);
            zs[0] = 1; zs[1] = 6; zs[2] = 0; zs[3] = 0;
            *(size_t *)(zs + 4) = path_len;
            memcpy(zs + 6, path, path_len);
            *((uint8_t *)zs + path_len + 0x18) = 0;
        } else {
            zs = (uint32_t *)(*_zend_string_init_interned)((char *)path, path_len, 1);
        }
        added = zend_hash_add_empty_element((uint8_t *)phar + 0x80, zs);
        if ((zs[1] & 0x40u) == 0 && (--zs[0], zs[0] == 0)) {
            if ((zs[1] & 0x80u) != 0) { free(zs); }
            else { _efree(); }
        }
        if (added == 0) return;
    }
}

/* FUN_00122d10 : phar_parse_metadata. If there is no serialized blob
 * (len==0) it clears the zval type tag and succeeds; otherwise it
 * delegates to the unserialize path (stubbed here). */
extern uint64_t phar_metadata_unserialize(void);     /* FUN_0011fb40 */
int phar_parse_metadata(uint8_t **buffer, zval *metadata)
{
    (void)buffer; (void)metadata;
    /* The binary's 3rd (length) argument is passed in a register the
     * decompiler dropped; modelled as unconditional "has data" here. */
    return (int)phar_metadata_unserialize();
}

/* FUN_00122ab0 : manifest hash destructor for a phar_entry_info*. */
extern void phar_entry_info_free(void *entry);        /* FUN_00122950 */
void phar_zip_entry_dtor(uint64_t *p)
{
    void *entry = (void *)*p;
    phar_entry_info_free(entry);
    if ((*((uint8_t *)entry + 0xa3) & 1) != 0) { free(entry); return; }
    _efree();
}

/* FUN_0010bc50 : drop the stale fname->phar mapping when replacing an
 * in-use alias; returns 0 on success, -1 otherwise. */
void *g_phar_registry_slots[3];                       /* DAT_001443b8/c8/d8 */
int phar_drop_alias(uint64_t *phar)
{
    if (*(int *)(phar + 0x22) == 0 && (*((uint8_t *)phar + 0x141) & 1) == 0) {
        long r = zend_hash_str_del(&DAT_00144238, (void *)phar[0], *(uint32_t *)(phar + 1));
        if ((int)r == 0) {
            g_phar_registry_slots[0] = 0;
            g_phar_registry_slots[1] = 0;
            g_phar_registry_slots[2] = 0;
            return 0;
        }
        return -1;
    }
    return -1;
}

/*
 * FUN_0010ce40 : phar_verify_signature. Large hash/openssl verifier.
 * Provided as a faithful-signature STUB (body omitted) - see
 * reconstruction_notes.md; it is outside the memory-safety slice of the
 * target and reconstructing it fully is unnecessary for the Q1 question.
 */
int phar_verify_signature(long fp, uint64_t end_of_phar, uint32_t sig_type,
                          long *sig, size_t sig_len, const char *fname,
                          void *signature_out, time_t *crc_out, void **error)
{
    (void)fp; (void)end_of_phar; (void)sig_type; (void)sig; (void)sig_len;
    (void)fname; (void)signature_out; (void)crc_out; (void)error;
    return 0;   /* stub: pretend verification succeeds */
}

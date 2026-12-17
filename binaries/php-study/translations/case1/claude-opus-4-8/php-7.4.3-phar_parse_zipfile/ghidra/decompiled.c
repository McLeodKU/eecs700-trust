/*
 * BugSpray Q2 (PHP, Case 1) - Native Ghidra decompiler output, verbatim.
 * Binary: phar.so  (localhost/php-study:2.4.43, PHP 7.4.3)
 * Arch:   x86:LE:64 (x86-64, little-endian), shared object, stripped.
 *
 * Target function : FUN_00112d10  == phar_parse_zipfile  (identified by xref to the
 *                   "end of central directory" / "conflicting file count" /
 *                   "corrupted central directory entry, no magic signature" strings)
 * Closure (application-defined callees that were decompiled):
 *   FUN_0010bc50  - alias-registry dedup helper (phar_free_alias-like)
 *   FUN_0010d9f0  - add parent "virtual directory" entries to archive (phar_add_virtual_dirs)
 *   FUN_0010ce40  - signature verification (MD5/SHA1/SHA256/SHA512/OpenSSL)
 *   FUN_00122d10  - metadata-unserialize wrapper (phar_parse_metadata); tail-calls FUN_0011fb40
 *   FUN_00122ab0  - manifest HashTable element destructor (passed as fn-ptr to zend_hash_init)
 *
 * This file contains Ghidra's actual decompiler output EXACTLY as returned by the
 * GhidraMCP server. It has not been renamed, cleaned up, simplified or corrected.
 */

/* ==========================================================================
 * TARGET: FUN_00112d10  (phar_parse_zipfile)  @ 0x00112d10  size 6403
 * ========================================================================== */

// WARNING: Removing unreachable block (ram,0x00113906)
// WARNING: Removing unreachable block (ram,0x001151f8)
// WARNING: Removing unreachable block (ram,0x00115213)
// WARNING: Removing unreachable block (ram,0x0011522e)
// WARNING: Removing unreachable block (ram,0x00115249)
// WARNING: Removing unreachable block (ram,0x00115264)
// WARNING: Removing unreachable block (ram,0x00113920)
// WARNING: Removing unreachable block (ram,0x0011392a)
// WARNING: Removing unreachable block (ram,0x0011527f)
// WARNING: Removing unreachable block (ram,0x001152a3)
// WARNING: Removing unreachable block (ram,0x001152ab)
// WARNING: Removing unreachable block (ram,0x0011587e)
// WARNING: Removing unreachable block (ram,0x0011588c)
// WARNING: Removing unreachable block (ram,0x0011394a)
// WARNING: Removing unreachable block (ram,0x001152c0)
// WARNING: Removing unreachable block (ram,0x001154d1)
// WARNING: Removing unreachable block (ram,0x001154f3)
// WARNING: Removing unreachable block (ram,0x001152ce)
// WARNING: Removing unreachable block (ram,0x001152d7)
// WARNING: Type propagation algorithm not settling

ulong FUN_00112d10(undefined8 param_1,undefined8 param_2,long param_3,undefined8 param_4,
                  long param_5,undefined8 *param_6,undefined8 *param_7)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  long lVar4;
  ushort uVar5;
  ushort uVar6;
  int iVar7;
  int iVar8;
  undefined4 uVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined8 *__ptr;
  char *pcVar12;
  char *__s;
  char *pcVar13;
  long lVar14;
  tm *__tp;
  time_t tVar15;
  ulong uVar16;
  ulong uVar17;
  undefined4 *puVar18;
  undefined8 uVar19;
  long *plVar20;
  uint uVar21;
  long lVar22;
  size_t __n;
  byte *pbVar23;
  uint *puVar24;
  byte *pbVar25;
  void *pvVar26;
  uint uVar27;
  uint uVar28;
  ulong uVar29;
  long in_FS_OFFSET;
  bool bVar30;
  bool bVar31;
  byte bVar32;
  uint uStack_11244;
  undefined4 uStack_11238;
  undefined4 uStack_11228;
  undefined1 *puStack_111a8;
  time_t tStack_111a0;
  tm tStack_11198;
  uint uStack_11158;
  undefined4 uStack_11154;
  undefined4 uStack_11150;
  undefined4 uStack_1114c;
  uint uStack_11148;
  uint uStack_1112c;
  byte *pbStack_11128;
  undefined4 uStack_11120;
  long lStack_11118;
  long lStack_11110;
  ulong uStack_11108;
  undefined8 *puStack_110e0;
  int iStack_110bc;
  ushort uStack_110b6;
  char cStack_110a8;
  char cStack_110a7;
  byte bStack_110a6;
  char cStack_110a5;
  undefined1 auStack_110a4 [4];
  byte bStack_110a0;
  char cStack_1109f;
  int aiStack_11088 [2];
  byte bStack_11080;
  byte bStack_1107e;
  char cStack_1107d;
  byte bStack_1107c;
  char cStack_1107b;
  byte bStack_1107a;
  char cStack_11079;
  undefined4 uStack_11078;
  undefined4 uStack_11074;
  uint uStack_11070;
  byte bStack_1106c;
  char cStack_1106b;
  byte bStack_1106a;
  char cStack_11069;
  uint uStack_1105e;
  undefined1 auStack_10058 [65576];

  bVar32 = 0;
  lVar4 = *(long *)(in_FS_OFFSET + 0x28);
  puStack_111a8 = (undefined1 *)0x0;
  puVar24 = &uStack_11158;
  for (lVar22 = 0x15; lVar22 != 0; lVar22 = lVar22 + -1) {
    puVar24[0] = 0;
    puVar24[1] = 0;
    puVar24 = puVar24 + 2;
  }
  puVar10 = (undefined1 *)_php_stream_tell(param_1);
  if (puVar10 < (undefined1 *)0x10017) {
    _php_stream_seek(param_1,0,0);
  }
  else {
    iVar7 = _php_stream_seek(param_1,0xfffffffffffeffea,2);
    if (iVar7 == -1) {
      _php_stream_free(param_1,3);
      if (param_7 != (undefined8 *)0x0) {
        zend_spprintf(param_7,0x1000,
                      "phar error: unable to search for end of central directory in zip-based phar \"%s\""
                      ,param_2);
        uStack_11244 = 0xffffffff;
        goto LAB_001133d3;
      }
      goto LAB_0011367d;
    }
    puVar10 = (undefined1 *)0x10016;
  }
  lVar22 = _php_stream_read(param_1,auStack_10058,puVar10);
  puVar11 = auStack_10058;
  if (lVar22 == 0) {
    _php_stream_free(param_1,3);
    if (param_7 != (undefined8 *)0x0) {
      zend_spprintf(param_7,0x1000,
                    "phar error: unable to read in data to search for end of central directory in zip-based phar \"%s\""
                    ,param_2);
      uStack_11244 = 0xffffffff;
      goto LAB_001133d3;
    }
  }
  else {
    do {
      puVar11 = memchr(puVar11 + 1,0x50,(long)puVar10 - ((long)(puVar11 + 1) - (long)auStack_10058))
      ;
      if (puVar11 == (undefined1 *)0x0) {
        _php_stream_free(param_1,3);
        if (param_7 == (undefined8 *)0x0) goto LAB_0011367d;
        zend_spprintf(param_7,0x1000,
                      "phar error: end of central directory not found in zip-based phar \"%s\"",
                      param_2);
        uStack_11244 = 0xffffffff;
        goto LAB_001133d3;
      }
    } while (((puVar10 < puVar11 + (0x16 - (long)auStack_10058)) ||
             (*(short *)(puVar11 + 1) != 0x54b)) || (puVar11[3] != '\x06'));
    uStack_11244 = 0;
    uVar5 = *(ushort *)(puVar11 + 10);
    uVar27 = *(uint *)(puVar11 + 0x10);
    uVar6 = *(ushort *)(puVar11 + 0x14);
    if ((puVar11[5] == '\0' && puVar11[7] == '\0') && (puVar11[6] == '\0' && puVar11[4] == '\0')) {
      if (*(ushort *)(puVar11 + 8) != uVar5) {
        if (param_7 != (undefined8 *)0x0) {
          zend_spprintf(param_7,0x1000,
                        "phar error: corrupt zip archive, conflicting file count in end of central directory record in zip-based phar \"%s\""
                        ,param_2);
        }
        _php_stream_free(param_1,3);
        uStack_11244 = 0xffffffff;
        goto LAB_001133d3;
      }
      if (DAT_001442c4 == 0) {
        __ptr = (undefined8 *)_ecalloc();
      }
      else {
        __ptr = (undefined8 *)__zend_calloc(1,0x148);
      }
      *(byte *)((long)__ptr + 0x141) =
           *(byte *)((long)__ptr + 0x141) & 0xfe | (byte)DAT_001442c4 & 1;
      if (uVar6 == 0) {
        *(undefined4 *)(__ptr + 0x26) = 0;
      }
      else {
        uVar17 = (ulong)uVar6;
        puStack_111a8 = puVar11 + 0x16;
        if (uVar17 != (long)puVar10 - ((long)puStack_111a8 - (long)auStack_10058)) {
          if (param_7 != (undefined8 *)0x0) {
            zend_spprintf(param_7,0x1000,
                          "phar error: corrupt zip archive, zip file comment truncated in zip-based phar \"%s\""
                          ,param_2);
          }
          _php_stream_free(param_1,3);
          if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
            _efree();
            uStack_11244 = 0xffffffff;
          }
          else {
            free(__ptr);
            uStack_11244 = 0xffffffff;
          }
          goto LAB_001133d3;
        }
        *(uint *)(__ptr + 0x27) = (uint)uVar6;
        iVar7 = FUN_00122d10(&puStack_111a8,__ptr + 0x25);
        puVar10 = puStack_111a8;
        if (iVar7 == -1) {
          *(undefined4 *)(__ptr + 0x27) = 0;
          if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
            puVar18 = (undefined4 *)_emalloc();
            *puVar18 = 1;
            uVar9 = 6;
          }
          else {
            puVar18 = (undefined4 *)__zend_malloc(uVar17 + 0x20 & 0xfffffffffffffff8);
            *puVar18 = 1;
            uVar9 = 0x86;
          }
          puVar18[1] = uVar9;
          *(undefined8 *)(puVar18 + 2) = 0;
          *(ulong *)(puVar18 + 4) = uVar17;
          memcpy(puVar18 + 6,puVar10,uVar17);
          *(undefined1 *)((long)puVar18 + uVar17 + 0x18) = 0;
          __ptr[0x25] = puVar18;
          *(undefined4 *)(__ptr + 0x26) = 0x106;
        }
      }
      if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
        pcVar12 = (char *)_estrndup(param_2,param_3);
      }
      else {
        pcVar12 = (char *)zend_strndup(param_2,param_3);
      }
      uStack_11238 = (undefined4)param_3;
      *__ptr = pcVar12;
      *(byte *)(__ptr + 0x28) = *(byte *)(__ptr + 0x28) | 0x20;
      *(undefined4 *)(__ptr + 1) = uStack_11238;
      __s = strrchr(pcVar12,0x2f);
      if (__s != (char *)0x0) {
        __n = (long)(pcVar12 + param_3) - (long)__s;
        pcVar13 = memchr(__s,0x2e,__n);
        __ptr[2] = pcVar13;
        if (pcVar13 == __s) {
          pcVar13 = memchr(pcVar13 + 1,0x2e,__n - 1);
          __ptr[2] = pcVar13;
        }
        if (pcVar13 != (char *)0x0) {
          *(int *)(__ptr + 3) = (int)(pcVar12 + param_3) - (int)pcVar13;
        }
      }
      uVar17 = (ulong)uVar27;
      _php_stream_seek(param_1,uVar17,0);
      puVar1 = __ptr + 9;
      _zend_hash_init(puVar1,uVar5,FUN_00122ab0,*(byte *)((long)__ptr + 0x141) & 1);
      puVar2 = __ptr + 0x17;
      _zend_hash_init(puVar2,5,0,*(byte *)((long)__ptr + 0x141) & 1);
      puVar3 = __ptr + 0x10;
      _zend_hash_init(puVar3,(uint)uVar5 + (uint)uVar5,0,*(byte *)((long)__ptr + 0x141) & 1);
      uStack_11120 = 0;
      uStack_110b6 = (*(byte *)((long)__ptr + 0x141) & 1) << 8 | 0x80 | uStack_110b6 & 0xfe7f;
      puStack_110e0 = __ptr;
      if (uVar5 == 0) {
        __ptr[0x20] = param_1;
        lVar22 = zend_hash_str_find(puVar1,".phar/stub.php",0xe);
        tStack_11198.tm_hour = 0xe;
        *(byte *)(__ptr + 0x28) = *(byte *)(__ptr + 0x28) & 0x7f | (lVar22 == 0) << 7;
        tStack_11198._0_8_ = __ptr;
        zend_hash_str_add(&DAT_00144238,*__ptr,param_3,&tStack_11198);
      }
      else {
        iVar7 = 0;
        do {
          lVar22 = _php_stream_tell(param_1);
          lVar14 = _php_stream_read(param_1,aiStack_11088,0x2e);
          if (lVar14 != 0x2e) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "unable to read central directory entry, truncated";
joined_r0x00114cb6:
            if (param_7 == (undefined8 *)0x0) goto LAB_00113d2a;
            goto LAB_00113d10;
          }
          if (aiStack_11088[0] != 0x2014b50) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "corrupted central directory entry, no magic signature";
            goto joined_r0x00114cb6;
          }
          if ((uStack_110b6 & 0x100) != 0) {
            iStack_110bc = iVar7;
          }
          uStack_11150 = uStack_11074;
          uStack_11158 = uStack_11070;
          uStack_1114c = uStack_11078;
          uVar28 = ((ushort)(short)cStack_1107b & 0xff) << 8 | (uint)bStack_1107c;
          uVar27 = (uint)bStack_1107a;
          uVar21 = ((ushort)(short)cStack_11079 & 0xff) << 8 | uVar27;
          tStack_111a0 = time((time_t *)0x0);
          __tp = localtime_r(&tStack_111a0,&tStack_11198);
          __tp->tm_mday = uVar27 & 0x1f;
          __tp->tm_year = ((int)uVar21 >> 9) + 0x50;
          __tp->tm_mon = ((int)uVar21 >> 5 & 0xfU) - 1;
          __tp->tm_hour = (int)uVar28 >> 0xb;
          __tp->tm_sec = uVar28 * 2 & 0x3e;
          __tp->tm_min = (int)uVar28 >> 5 & 0x3f;
          tVar15 = mktime(__tp);
          uStack_11148 = 0x1b6;
          uStack_11154 = (undefined4)tVar15;
          uStack_11108 = (ulong)uStack_1105e;
          lStack_11118 = (ulong)(((ushort)(short)cStack_11069 & 0xff) << 8 | (uint)bStack_1106a) +
                         (ulong)uStack_1105e + 0x1e +
                         (ulong)(((ushort)(short)cStack_1106b & 0xff) << 8 | (uint)bStack_1106c);
          lStack_11110 = lStack_11118;
          if ((bStack_11080 & 1) != 0) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "Cannot process encrypted zip files";
            goto joined_r0x00114cb6;
          }
          if (CONCAT11(cStack_1106b,bStack_1106c) == 0) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "Cannot process zips created from stdin (zero-length filename)";
            goto joined_r0x00114cb6;
          }
          uStack_1112c = ((ushort)(short)cStack_1106b & 0xff) << 8 | (uint)bStack_1106c;
          if ((uStack_110b6 & 0x100) == 0) {
            pbStack_11128 = (byte *)_emalloc();
          }
          else {
            pbStack_11128 = (byte *)__zend_malloc(uStack_1112c + 1);
          }
          uVar29 = (ulong)uStack_1112c;
          uVar16 = _php_stream_read(param_1,pbStack_11128,uVar29);
          if (uVar29 != uVar16) {
            if ((uStack_110b6 & 0x100) == 0) {
              _efree();
            }
            else {
              free(pbStack_11128);
            }
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "unable to read in filename from central directory, truncated";
            goto joined_r0x00114cb6;
          }
          pbStack_11128[uStack_1112c] = 0;
          if (pbStack_11128[uStack_1112c - 1] == 0x2f) {
            uStack_110b6 = uStack_110b6 | 8;
            if (1 < uStack_1112c) {
              uStack_1112c = uStack_1112c - 1;
            }
            uStack_11148 = uStack_11148 | 0x1ff;
          }
          else {
            uStack_110b6 = uStack_110b6 & 0xfff7;
          }
          if (uStack_1112c != 0x13) {
LAB_00113338:
            FUN_0010d9f0(__ptr,pbStack_11128);
            if (cStack_11069 == '\0' && bStack_1106a == 0) goto LAB_00113360;
            lVar22 = _php_stream_tell(param_1);
            uVar27 = (uint)CONCAT21((short)cStack_11069,bStack_1106a);
            goto LAB_00113a52;
          }
          lVar14 = 0x13;
          bVar30 = false;
          bVar31 = true;
          pbVar23 = pbStack_11128;
          pbVar25 = (byte *)".phar/signature.bin";
          do {
            if (lVar14 == 0) break;
            lVar14 = lVar14 + -1;
            bVar30 = *pbVar23 < *pbVar25;
            bVar31 = *pbVar23 == *pbVar25;
            pbVar23 = pbVar23 + (ulong)bVar32 * -2 + 1;
            pbVar25 = pbVar25 + (ulong)bVar32 * -2 + 1;
          } while (bVar31);
          if ((!bVar30 && !bVar31) != bVar30) goto LAB_00113338;
          _php_stream_tell(param_1);
          if ((uStack_110b6 & 0x100) == 0) {
            _efree();
          }
          else {
            free(pbStack_11128);
          }
          lVar14 = _php_stream_fopen_tmpfile(0);
          if (lVar14 == 0) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            if (param_7 == (undefined8 *)0x0) goto LAB_00113631;
            pvVar26 = (void *)*__ptr;
            pcVar12 = "couldn\'t open temporary file";
            goto LAB_0011361b;
          }
          _php_stream_seek(param_1,0,0);
          _php_stream_copy_to_stream_ex(param_1,lVar14,uStack_11108,0);
          _php_stream_seek(param_1,uVar17,0);
          _php_stream_copy_to_stream_ex(param_1,lVar14,lVar22 - uVar17,0);
          if (puStack_111a8 != (undefined1 *)0x0) {
            _php_stream_write(lVar14,puStack_111a8,uVar6);
          }
          _php_stream_seek(param_1,(ulong)(((ushort)(short)cStack_11069 & 0xff) << 8 |
                                          (uint)bStack_1106a) + 0x1e + uStack_1112c + uStack_11108,0
                          );
          puVar18 = (undefined4 *)_emalloc(uStack_11158);
          uVar16 = _php_stream_read(param_1,puVar18,uStack_11158);
          uVar27 = uStack_11158;
          if ((uStack_11158 != uVar16) || (uVar16 < 9)) {
            _php_stream_free(lVar14,3);
            _efree(puVar18);
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            pvVar26 = (void *)*__ptr;
            pcVar12 = "signature cannot be read";
            if (param_7 == (undefined8 *)0x0) goto LAB_00113635;
            goto LAB_0011361b;
          }
          uVar9 = *puVar18;
          *(undefined4 *)((long)__ptr + 0x114) = uVar9;
          uVar19 = _php_stream_tell(lVar14);
          iVar8 = FUN_0010ce40(lVar14,uVar19,uVar9,puVar18 + 2,uVar27 - 8,param_2,__ptr + 0x24,
                               &tStack_111a0,param_7);
          if (iVar8 == -1) {
            _efree(puVar18);
            if (param_7 == (undefined8 *)0x0) {
              _php_stream_free(lVar14,3);
              zend_hash_destroy(puVar1);
              *(undefined4 *)(__ptr + 10) = 8;
              zend_hash_destroy(puVar2);
              *(undefined4 *)(__ptr + 0x18) = 8;
              zend_hash_destroy(puVar3);
              *(undefined4 *)(__ptr + 0x11) = 8;
              _php_stream_free(param_1,3);
              zval_ptr_dtor(__ptr + 0x25);
              if (__ptr[0x24] != 0) {
                _efree();
              }
              goto LAB_00113631;
            }
            _php_stream_free(lVar14,3);
            zend_spprintf(&tStack_11198,0x1000,"signature cannot be verified: %s",*param_7);
            _efree(*param_7);
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            zend_spprintf(param_7,0x1000,"phar error: %s in zip-based phar \"%s\"",
                          tStack_11198._0_8_,*__ptr);
            if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
              _efree();
            }
            else {
              free((void *)*__ptr);
            }
            if ((void *)__ptr[4] != (void *)0x0) {
              if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
                _efree();
              }
              else {
                free((void *)__ptr[4]);
              }
            }
            if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
              _efree();
            }
            else {
              free(__ptr);
            }
            _efree(tStack_11198._0_8_);
            goto LAB_0011367d;
          }
          *(int *)(__ptr + 0x23) = (int)tStack_111a0;
          _php_stream_free(lVar14,3);
          _efree(puVar18);
          if (iVar7 != uVar5 - 1) {
            zend_hash_destroy(puVar1);
            *(undefined4 *)(__ptr + 10) = 8;
            zend_hash_destroy(puVar2);
            *(undefined4 *)(__ptr + 0x18) = 8;
            zend_hash_destroy(puVar3);
            *(undefined4 *)(__ptr + 0x11) = 8;
            _php_stream_free(param_1,3);
            zval_ptr_dtor(__ptr + 0x25);
            if (__ptr[0x24] != 0) {
              _efree();
            }
            if (param_7 == (undefined8 *)0x0) goto LAB_00113631;
            pvVar26 = (void *)*__ptr;
            pcVar12 = "entries exist after signature, invalid phar";
            goto LAB_0011361b;
          }
          iVar7 = iVar7 + 1;
        } while ((ushort)iVar7 < uVar5);
        __ptr[0x20] = param_1;
        lVar22 = zend_hash_str_find(puVar1,".phar/stub.php",0xe);
        tStack_11198.tm_hour = 0xe;
        *(byte *)(__ptr + 0x28) = *(byte *)(__ptr + 0x28) & 0x7f | (lVar22 == 0) << 7;
        tStack_11198._0_8_ = __ptr;
        zend_hash_str_add(&DAT_00144238,*__ptr,param_3,&tStack_11198);
      }
      if (param_5 == 0) {
        if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
          uVar19 = _estrndup(*__ptr,param_3);
        }
        else {
          uVar19 = zend_strndup();
        }
        __ptr[4] = uVar19;
        *(undefined4 *)(__ptr + 5) = uStack_11238;
      }
      else {
        plVar20 = (long *)zend_hash_str_find(&DAT_00144278,param_4,param_5);
        if (((plVar20 != (long *)0x0) && (*plVar20 != 0)) &&
           (iVar7 = FUN_0010bc50(*plVar20,param_4,param_5), iVar7 != 0)) {
          if (param_7 != (undefined8 *)0x0) {
            zend_spprintf(param_7,0x1000,
                          "phar error: Unable to add zip-based phar \"%s\" with explicit alias, alias is already in use"
                          ,param_2);
          }
          zend_hash_str_del(&DAT_00144238,*__ptr,param_3);
          goto LAB_0011367d;
        }
        tStack_11198.tm_hour = 0xe;
        tStack_11198._0_8_ = __ptr;
        zend_hash_str_add(&DAT_00144278,0,*(undefined4 *)(__ptr + 5),&tStack_11198);
        if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
          uVar19 = _estrndup(param_4,param_5);
        }
        else {
          uVar19 = zend_strndup();
        }
        __ptr[4] = uVar19;
        uStack_11228 = (undefined4)param_5;
        *(undefined4 *)(__ptr + 5) = uStack_11228;
      }
      *(byte *)(__ptr + 0x28) = *(byte *)(__ptr + 0x28) | 1;
      if (param_6 != (undefined8 *)0x0) {
        *param_6 = __ptr;
      }
      goto LAB_001133d3;
    }
    _php_stream_free(param_1,3);
    if (param_7 != (undefined8 *)0x0) {
      zend_spprintf(param_7,0x1000,
                    "phar error: split archives spanning multiple zips cannot be processed in zip-based phar \"%s\""
                    ,param_2);
      uStack_11244 = 0xffffffff;
      goto LAB_001133d3;
    }
  }
  goto LAB_0011367d;
  while( true ) {
    if ((cStack_110a8 == 'n') && (cStack_110a7 == 'u')) {
      lVar14 = _php_stream_read(param_1,auStack_110a4,0xe);
      uVar27 = (uVar27 - 4) - (int)lVar14;
      if (lVar14 != 0xe) goto LAB_00113bd0;
      if (0xe < (ushort)CONCAT21((short)cStack_110a5,bStack_110a6)) {
        _php_stream_seek(param_1,(ulong)(((ushort)(short)cStack_110a5 & 0xff) << 8 |
                                        (uint)bStack_110a6) - 2,1);
      }
      uStack_11148 = ((ushort)(short)cStack_1109f & 1) << 8 | (uint)bStack_110a0 |
                     uStack_11148 & 0xf000;
    }
    else {
      _php_stream_seek(param_1,((ushort)(short)cStack_110a5 & 0xff) << 8 | (uint)bStack_110a6,1);
      uVar27 = uVar27 + (-4 - (uint)CONCAT21((short)cStack_110a5,bStack_110a6));
    }
    if ((short)uVar27 == 0) break;
LAB_00113a52:
    lVar14 = _php_stream_read(param_1,&cStack_110a8,4);
    if (lVar14 != 4) {
LAB_00113bd0:
      if ((uStack_110b6 & 0x100) == 0) {
        _efree();
      }
      else {
        free(pbStack_11128);
      }
      zend_hash_destroy(puVar1);
      *(undefined4 *)(__ptr + 10) = 8;
      zend_hash_destroy(puVar2);
      *(undefined4 *)(__ptr + 0x18) = 8;
      zend_hash_destroy(puVar3);
      *(undefined4 *)(__ptr + 0x11) = 8;
      _php_stream_free(param_1,3);
      zval_ptr_dtor(__ptr + 0x25);
      if (__ptr[0x24] != 0) {
        _efree();
      }
      if (param_7 != (undefined8 *)0x0) {
        pvVar26 = (void *)*__ptr;
        pcVar12 = "Unable to process extra field header for file in central directory";
LAB_0011361b:
        zend_spprintf(param_7,0x1000,"phar error: %s in zip-based phar \"%s\"",pcVar12,pvVar26);
      }
LAB_00113631:
      pvVar26 = (void *)*__ptr;
LAB_00113635:
      if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
        _efree();
      }
      else {
        free(pvVar26);
      }
      if ((void *)__ptr[4] != (void *)0x0) {
        if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
          _efree();
        }
        else {
          free((void *)__ptr[4]);
        }
      }
      if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) goto LAB_00113678;
      goto LAB_00113d71;
    }
  }
  _php_stream_seek(param_1,(ulong)(((ushort)(short)cStack_11069 & 0xff) << 8 | (uint)bStack_1106a) +
                           lVar22,0);
LAB_00113360:
  if (CONCAT11(cStack_1107d,bStack_1107e) < 99) {
                    // WARNING: Could not recover jumptable at 0x00113391. Too many branches
                    // WARNING: Treating indirect jump as call
    uVar17 = (*(code *)(&DAT_00133bc0 +
                       *(int *)(&DAT_00133bc0 +
                               (ulong)((uint)(ushort)((short)cStack_1107d << 8) | (uint)bStack_1107e
                                      ) * 4)))();
    return uVar17;
  }
  if ((uStack_110b6 & 0x100) == 0) {
    _efree();
  }
  else {
    free(pbStack_11128);
  }
  zend_hash_destroy(puVar1);
  *(undefined4 *)(__ptr + 10) = 8;
  zend_hash_destroy(puVar2);
  *(undefined4 *)(__ptr + 0x18) = 8;
  zend_hash_destroy(puVar3);
  *(undefined4 *)(__ptr + 0x11) = 8;
  _php_stream_free(param_1,3);
  zval_ptr_dtor(__ptr + 0x25);
  if (__ptr[0x24] != 0) {
    _efree();
  }
  pvVar26 = (void *)*__ptr;
  if (param_7 != (undefined8 *)0x0) {
    pcVar12 = "unsupported compression method (unknown) used in this zip";
LAB_00113d10:
    zend_spprintf(param_7,0x1000,"phar error: %s in zip-based phar \"%s\"",pcVar12,pvVar26);
    pvVar26 = (void *)*__ptr;
  }
LAB_00113d2a:
  if ((*(byte *)((long)__ptr + 0x141) & 1) == 0) {
    _efree();
  }
  else {
    free(pvVar26);
  }
  bVar32 = *(byte *)((long)__ptr + 0x141) & 1;
  if ((void *)__ptr[4] != (void *)0x0) {
    if (bVar32 == 0) {
      _efree();
      bVar32 = *(byte *)((long)__ptr + 0x141) & 1;
    }
    else {
      free((void *)__ptr[4]);
      bVar32 = *(byte *)((long)__ptr + 0x141) & 1;
    }
  }
  if (bVar32 != 0) {
LAB_00113d71:
    free(__ptr);
    uStack_11244 = 0xffffffff;
    goto LAB_001133d3;
  }
LAB_00113678:
  _efree();
LAB_0011367d:
  uStack_11244 = 0xffffffff;
LAB_001133d3:
  if (lVar4 == *(long *)(in_FS_OFFSET + 0x28)) {
    return (ulong)uStack_11244;
  }
                    // WARNING: Subroutine does not return
  __stack_chk_fail();
}


/* ==========================================================================
 * CLOSURE: FUN_0010bc50  @ 0x0010bc50  size 92   (alias-registry dedup helper)
 * ========================================================================== */

undefined8 FUN_0010bc50(undefined8 *param_1)

{
  undefined8 uVar1;

  if ((*(int *)(param_1 + 0x22) == 0) && ((*(byte *)((long)param_1 + 0x141) & 1) == 0)) {
    uVar1 = zend_hash_str_del(&DAT_00144238,*param_1,*(undefined4 *)(param_1 + 1));
    if ((int)uVar1 == 0) {
      DAT_001443d8 = 0;
      DAT_001443c8 = 0;
      DAT_001443b8 = 0;
      return uVar1;
    }
    return 0xffffffff;
  }
  return 0xffffffff;
}


/* ==========================================================================
 * CLOSURE: FUN_0010d9f0  @ 0x0010d9f0  size 266  (add parent virtual-dir entries)
 * ========================================================================== */

// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_0010d9f0(long param_1,char *param_2,size_t param_3)

{
  int *__ptr;
  long lVar1;
  char *pcVar2;

  do {
    while( true ) {
      if (param_3 == 0) {
        return;
      }
      pcVar2 = param_2 + (param_3 - 1);
      while( true ) {
        if (pcVar2 < param_2) {
          return;
        }
        if (*pcVar2 == '/') break;
        pcVar2 = pcVar2 + -1;
      }
      param_3 = (long)pcVar2 - (long)param_2;
      if (param_3 == 0) {
        return;
      }
      if ((*(byte *)(param_1 + 0x84) & 0x80) == 0) {
        __ptr = (int *)_emalloc(param_3 + 0x20 & 0xfffffffffffffff8);
        __ptr[0] = 1;
        __ptr[1] = 6;
        __ptr[2] = 0;
        __ptr[3] = 0;
        *(size_t *)(__ptr + 4) = param_3;
        memcpy(__ptr + 6,param_2,param_3);
        *(undefined1 *)((long)__ptr + param_3 + 0x18) = 0;
      }
      else {
        __ptr = (int *)(*_zend_string_init_interned)(param_2,param_3,1);
      }
      lVar1 = zend_hash_add_empty_element(param_1 + 0x80,__ptr);
      if (((__ptr[1] & 0x40U) == 0) && (*__ptr = *__ptr + -1, *__ptr == 0)) break;
LAB_0010daa0:
      if (lVar1 == 0) {
        return;
      }
    }
    if ((__ptr[1] & 0x80U) != 0) {
      free(__ptr);
      goto LAB_0010daa0;
    }
    _efree();
    if (lVar1 == 0) {
      return;
    }
  } while( true );
}


/* ==========================================================================
 * CLOSURE: FUN_0010ce40  @ 0x0010ce40  size 1669 (signature verification)
 * ========================================================================== */

undefined8
FUN_0010ce40(undefined8 param_1,ulong param_2,undefined4 param_3,long *param_4,ulong param_5,
            undefined8 param_6,undefined8 param_7,long *param_8,long param_9)

{
  ulong uVar1;
  int iVar2;
  EVP_MD *type;
  long lVar3;
  int *piVar4;
  BIO *bp;
  EVP_PKEY *pkey;
  EVP_MD_CTX *ctx;
  size_t cnt;
  ulong uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  long in_FS_OFFSET;
  uint local_598;
  undefined8 local_560;
  undefined1 local_558 [208];
  long local_488;
  long local_480;
  int local_478;
  undefined4 uStack_474;
  long local_470;
  long local_468;
  long local_460;
  long local_458;
  long local_450;
  undefined1 local_448 [1032];
  long local_40;

  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  _php_stream_seek(param_1,0,0);
  switch(param_3) {
  default:
    uVar7 = 0xffffffff;
    if (param_9 != 0) {
      zend_spprintf(param_9,0,"broken or unsupported signature");
    }
    goto LAB_0010cee0;
  case 1:
    if (0xf < param_5) {
      PHP_MD5Init(local_558);
      uVar5 = 0x400;
      if (param_2 < 0x401) {
        uVar5 = param_2;
      }
      while (lVar3 = _php_stream_read(param_1,local_448,uVar5), lVar3 != 0) {
        param_2 = param_2 - lVar3;
        PHP_MD5Update(local_558,local_448,lVar3);
        if (param_2 < uVar5) {
          uVar5 = param_2;
        }
      }
      PHP_MD5Final(&local_488,local_558);
      if (local_480 == param_4[1] && local_488 == *param_4) {
        uVar6 = 0x10;
LAB_0010d42d:
        uVar7 = 0;
        iVar2 = FUN_0010a700(&local_488,uVar6,param_7);
        *param_8 = (long)iVar2;
        goto LAB_0010cee0;
      }
    }
    break;
  case 2:
    if (0x13 < param_5) {
      PHP_SHA1Init(local_558);
      uVar5 = 0x400;
      if (param_2 < 0x401) {
        uVar5 = param_2;
      }
      while (lVar3 = _php_stream_read(param_1,local_448,uVar5), lVar3 != 0) {
        param_2 = param_2 - lVar3;
        PHP_SHA1Update(local_558,local_448,lVar3);
        if (param_2 < uVar5) {
          uVar5 = param_2;
        }
      }
      PHP_SHA1Final(&local_488,local_558);
      if ((local_480 == param_4[1] && local_488 == *param_4) && (local_478 == (int)param_4[2])) {
        uVar6 = 0x14;
        goto LAB_0010d42d;
      }
    }
    break;
  case 3:
    if (0x1f < param_5) {
      PHP_SHA256Init(local_558);
      uVar5 = 0x400;
      if (param_2 < 0x401) {
        uVar5 = param_2;
      }
      while (lVar3 = _php_stream_read(param_1,local_448,uVar5), lVar3 != 0) {
        param_2 = param_2 - lVar3;
        PHP_SHA256Update(local_558,local_448,lVar3);
        if (param_2 < uVar5) {
          uVar5 = param_2;
        }
      }
      PHP_SHA256Final(&local_488,local_558);
      if ((local_480 == param_4[1] && local_488 == *param_4) &&
         (local_470 == param_4[3] && CONCAT44(uStack_474,local_478) == param_4[2])) {
        uVar6 = 0x20;
        goto LAB_0010d42d;
      }
    }
    break;
  case 4:
    if (0x3f < param_5) {
      PHP_SHA512Init(local_558);
      uVar5 = 0x400;
      if (param_2 < 0x401) {
        uVar5 = param_2;
      }
      while (lVar3 = _php_stream_read(param_1,local_448,uVar5), lVar3 != 0) {
        param_2 = param_2 - lVar3;
        PHP_SHA512Update(local_558,local_448,lVar3);
        if (param_2 < uVar5) {
          uVar5 = param_2;
        }
      }
      PHP_SHA512Final(&local_488,local_558);
      if ((((local_480 == param_4[1] && local_488 == *param_4) &&
           (local_470 == param_4[3] && CONCAT44(uStack_474,local_478) == param_4[2])) &&
          (local_460 == param_4[5] && local_468 == param_4[4])) &&
         (local_450 == param_4[7] && local_458 == param_4[6])) {
        uVar6 = 0x40;
        goto LAB_0010d42d;
      }
    }
    break;
  case 0x10:
    type = EVP_sha1();
    zend_spprintf(&local_560,0,"%s.pubkey");
    lVar3 = _php_stream_open_wrapper_ex(local_560,&DAT_0013100e,0,0,0);
    _efree(local_560);
    if (lVar3 == 0) {
LAB_0010d462:
      if (param_9 != 0) {
        zend_spprintf(param_9,0,"openssl public key could not be read");
      }
    }
    else {
      piVar4 = (int *)_php_stream_copy_to_mem(lVar3,0xffffffffffffffff,0);
      if ((piVar4 == (int *)0x0) || (*(long *)(piVar4 + 4) == 0)) {
        _php_stream_free(lVar3,3);
        goto LAB_0010d462;
      }
      _php_stream_free(lVar3,3);
      bp = BIO_new_mem_buf(piVar4 + 6,piVar4[4]);
      if (bp == (BIO *)0x0) {
        if (((*(byte *)(piVar4 + 1) & 0x40) == 0) && (*piVar4 = *piVar4 + -1, *piVar4 == 0)) {
          _efree(piVar4);
        }
LAB_0010d4d2:
        if (param_9 != 0) {
          zend_spprintf(param_9,0,"openssl signature could not be processed");
        }
      }
      else {
        pkey = PEM_read_bio_PUBKEY(bp,(EVP_PKEY **)0x0,(undefined1 *)0x0,(void *)0x0);
        BIO_free(bp);
        if (((*(byte *)(piVar4 + 1) & 0x40) == 0) && (*piVar4 = *piVar4 + -1, *piVar4 == 0)) {
          _efree(piVar4);
        }
        if (pkey == (EVP_PKEY *)0x0) goto LAB_0010d4d2;
        ctx = (EVP_MD_CTX *)EVP_MD_CTX_new();
        EVP_DigestInit(ctx,type);
        uVar5 = 0x400;
        if (param_2 < 0x401) {
          uVar5 = param_2;
        }
        _php_stream_seek(param_1,0,0);
        uVar1 = param_2;
        while ((uVar1 != 0 && (cnt = _php_stream_read(param_1,local_448,uVar5), cnt != 0))) {
          param_2 = param_2 - cnt;
          EVP_DigestUpdate(ctx,local_448,cnt);
          uVar1 = uVar5;
          if (param_2 < uVar5) {
            uVar5 = param_2;
            uVar1 = param_2;
          }
        }
        local_598 = (uint)param_5;
        iVar2 = EVP_VerifyFinal(ctx,(uchar *)param_4,local_598,pkey);
        if (iVar2 == 1) {
          uVar7 = 0;
          EVP_PKEY_free(pkey);
          EVP_MD_CTX_free(ctx);
          iVar2 = FUN_0010a700(param_4,param_5,param_7);
          *param_8 = (long)iVar2;
          goto LAB_0010cee0;
        }
        EVP_PKEY_free(pkey);
        EVP_MD_CTX_free(ctx);
        if (param_9 != 0) {
          zend_spprintf(param_9,0,"broken openssl signature");
        }
      }
    }
    goto LAB_0010cfcd;
  }
  if (param_9 != 0) {
    zend_spprintf(param_9,0,"broken signature");
  }
LAB_0010cfcd:
  uVar7 = 0xffffffff;
LAB_0010cee0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return uVar7;
}


/* ==========================================================================
 * CLOSURE: FUN_00122d10  @ 0x00122d10  size 19 (metadata-unserialize wrapper;
 *          tail-calls FUN_0011fb40 which was left outside the translated slice)
 * ========================================================================== */

undefined8 FUN_00122d10(undefined8 param_1,long param_2,int param_3)

{
  undefined8 uVar1;

  if (param_3 == 0) {
    *(undefined4 *)(param_2 + 8) = 0;
    return 0;
  }
  uVar1 = FUN_0011fb40();
  return uVar1;
}


/* ==========================================================================
 * CLOSURE: FUN_00122ab0  @ 0x00122ab0  size 36 (manifest HashTable dtor)
 * ========================================================================== */

void FUN_00122ab0(undefined8 *param_1)

{
  void *__ptr;

  __ptr = (void *)*param_1;
  FUN_00122950(__ptr);
  if ((*(byte *)((long)__ptr + 0xa3) & 1) != 0) {
    free(__ptr);
    return;
  }
  _efree();
  return;
}

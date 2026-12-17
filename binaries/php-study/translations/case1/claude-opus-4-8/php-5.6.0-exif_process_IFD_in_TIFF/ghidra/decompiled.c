/*
 * BugSpray Q2 (PHP, Case 1) — GhidraMCP native decompiler output (verbatim)
 * Binary : libphp5.so (era 2.4.9, PHP 5.6.0~beta4), x86:LE:64
 * Target : exif_process_IFD_in_TIFF  ==  FUN_002b0790 @ 0x002b0790
 *
 * This file contains Ghidra's actual C-like decompiler output, exactly as
 * returned by the MCP server. Names, types and artifacts (undefinedN,
 * CONCAT11, in_FS_OFFSET stack-guard, LAB_*, etc.) are preserved unchanged.
 * The internal (static) exif functions carry no symbols in this stripped
 * engine object, so Ghidra assigned FUN_<addr> names.
 *
 * Function map (recovered by signature + call-graph from zif_exif_read_data):
 *   FUN_002b0790  exif_process_IFD_in_TIFF   (TARGET)
 *   FUN_002aea60  php_ifd_get32u/s  (4-byte reader, motorola/intel)
 *   FUN_002ae9a0  exif_file_sections_add
 *   FUN_002add10  exif_file_section_realloc
 *   FUN_002adde0  exif_thumbnail_build
 *   FUN_002ad1b0  exif_get_tagname
 *   FUN_002ad360  exif_error_docref  (varargs error logger)
 *   FUN_002af430  exif_process_IFD_TAG
 */

/* ===================================================================== */
/* TARGET: FUN_002b0790  (exif_process_IFD_in_TIFF)  @ 0x002b0790        */
/* ===================================================================== */

undefined4 FUN_002b0790(undefined8 *param_1,long param_2,int param_3)

{
  long lVar1;
  ulong uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined4 uVar7;
  long lVar8;
  ulong uVar9;
  undefined8 uVar10;
  ulong uVar11;
  undefined8 uVar12;
  char *pcVar13;
  long lVar14;
  undefined *puVar15;
  long lVar16;
  ushort uVar17;
  uint uVar18;
  ushort *puVar19;
  ushort uVar20;
  long in_FS_OFFSET;
  ulong in_stack_fffffffffffffef8;
  undefined4 uVar21;
  long local_e8;
  ulong local_e0;
  ulong local_b8;
  long local_a0;
  undefined1 local_88 [72];
  long local_40;

  puVar15 = &DAT_00ba8400;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_3 != 9) && (puVar15 = &DAT_00ba8620, param_3 == 10)) {
    puVar15 = &DAT_00ba8380;
  }
  if (*(int *)(param_1 + 0x41) < 0x65) {
    if ((ulong)param_1[3] < param_2 + 2U) {
      pcVar13 = "Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)";
    }
    else {
      iVar3 = FUN_002ae9a0(param_1 + 0x42,param_1 + 0x43,0x123,2);
      _php_stream_seek(*param_1,param_2,0);
      lVar8 = (long)iVar3 * 0x18;
      _php_stream_read(*param_1,*(undefined8 *)(param_1[0x43] + 0x10 + lVar8),2);
      puVar19 = *(ushort **)(param_1[0x43] + 0x10 + lVar8);
      if (*(int *)(param_1 + 0xe) == 0) {
        uVar17 = *puVar19;
      }
      else {
        uVar17 = CONCAT11((char)*puVar19,*(undefined1 *)((long)puVar19 + 1));
      }
      uVar18 = (uint)uVar17;
      uVar9 = (ulong)(int)(uVar18 * 0xc + 6);
      if (uVar9 + param_2 <= (ulong)param_1[3]) {
        iVar4 = FUN_002add10(param_1,iVar3,uVar9);
        if (iVar4 == 0) {
          _php_stream_read(*param_1,*(long *)(param_1[0x43] + 0x10 + lVar8) + 2,uVar9 - 2);
          local_a0 = param_1[0x43];
          iVar4 = *(int *)(param_1 + 0xe);
          local_e8 = local_a0 + lVar8;
          lVar14 = *(long *)(local_e8 + 0x10);
          iVar5 = FUN_002aea60(lVar14 + -4 + uVar9,iVar4);
          uVar7 = 0;
          if (uVar18 != 0) {
            lVar16 = 2;
            lVar1 = (ulong)(uVar18 - 1) * 0xc + 0xe;
            local_b8 = 0;
            puVar19 = (ushort *)(lVar14 + 2);
            local_e0 = uVar9;
            if (iVar4 == 0) goto LAB_002b0aad;
LAB_002b09d0:
            uVar21 = (undefined4)(in_stack_fffffffffffffef8 >> 0x20);
            uVar17 = CONCAT11((char)*puVar19,*(undefined1 *)((long)puVar19 + 1));
            uVar20 = CONCAT11((char)puVar19[1],*(undefined1 *)((long)puVar19 + 3));
            uVar18 = (uint)uVar20;
            if (uVar18 != 0xd && 0xc < uVar20) goto LAB_002b0ad5;
LAB_002b09f8:
            iVar6 = FUN_002aea60(puVar19 + 2,iVar4);
            uVar11 = (ulong)(uint)(iVar6 * *(int *)(&DAT_005644c0 + (long)(int)uVar18 * 4));
            if (4 < uVar11) goto LAB_002b0b4a;
            if (uVar18 == 4) {
              uVar18 = FUN_002aea60(puVar19 + 4,iVar4);
              local_b8 = (ulong)uVar18;
            }
            else if (uVar18 < 5) {
              if (uVar18 == 3) {
                if (iVar4 == 0) {
                  uVar20 = puVar19[4];
                }
                else {
                  uVar20 = CONCAT11((char)puVar19[4],*(undefined1 *)((long)puVar19 + 9));
                }
                local_b8 = (ulong)(int)(uint)uVar20;
              }
            }
            else if (uVar18 == 8) {
              if (iVar4 == 0) {
                uVar20 = puVar19[4];
              }
              else {
                uVar20 = CONCAT11((char)puVar19[4],*(undefined1 *)((long)puVar19 + 9));
              }
              local_b8 = (ulong)(short)uVar20;
            }
            else if (uVar18 == 9) {
              iVar6 = FUN_002aea60(puVar19 + 4,iVar4);
              local_b8 = (ulong)iVar6;
            }
            do {
              uVar2 = local_e0;
              if (uVar17 == 0x106) {
                if (local_b8 < 9) {
                  uVar11 = 1L << ((byte)local_b8 & 0x3f);
                  if ((uVar11 & 0x16c) == 0) {
                    if ((uVar11 & 0x13) != 0) {
                      *(undefined4 *)((long)param_1 + 0x2c) = 0;
                    }
                  }
                  else {
                    *(undefined4 *)((long)param_1 + 0x2c) = 1;
                  }
                }
              }
              else if (uVar17 < 0x107) {
                if (uVar17 == 0x100) {
LAB_002b0c10:
                  *(undefined4 *)(param_1 + 5) = (undefined4)local_b8;
                }
                else if (uVar17 == 0x101) {
LAB_002b0bbe:
                  *(undefined4 *)((long)param_1 + 0x24) = (undefined4)local_b8;
                }
              }
              else {
                if (uVar17 == 0xa002) goto LAB_002b0c10;
                if (uVar17 == 0xa003) goto LAB_002b0bbe;
              }
              while( true ) {
                local_e0 = uVar2;
                lVar16 = lVar16 + 0xc;
                if (lVar16 == lVar1) {
                  uVar11 = param_1[3];
                  if (uVar11 < (ulong)(param_2 + *(long *)(local_e8 + 8))) goto LAB_002b1076;
                  if (uVar9 < local_e0) {
                    if (uVar11 < local_e0 + param_2) {
                      FUN_002ad360(0,param_1,2,
                                   "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)"
                                   ,uVar11,param_2,local_e0);
                      goto LAB_002b0815;
                    }
                    iVar3 = FUN_002add10(param_1,iVar3,local_e0);
                    if (iVar3 != 0) goto LAB_002b080d;
                    _php_stream_read(*param_1,uVar9 + *(long *)(param_1[0x43] + 0x10 + lVar8),
                                     local_e0 - uVar9);
                    local_a0 = param_1[0x43];
                    iVar4 = *(int *)(param_1 + 0xe);
                  }
                  uVar10 = 0;
                  lVar14 = 2;
                  goto LAB_002b0dc2;
                }
                puVar19 = (ushort *)(*(long *)(local_e8 + 0x10) + lVar16);
                if (iVar4 != 0) goto LAB_002b09d0;
LAB_002b0aad:
                uVar21 = (undefined4)(in_stack_fffffffffffffef8 >> 0x20);
                uVar17 = *puVar19;
                uVar18 = (uint)puVar19[1];
                if (puVar19[1] < 0xe) goto LAB_002b09f8;
LAB_002b0ad5:
                uVar10 = FUN_002ad1b0(uVar17,local_88,0xfffffff4,puVar15);
                in_stack_fffffffffffffef8 = CONCAT44(uVar21,uVar18);
                FUN_002ad360(0,param_1,8,
                             "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE"
                             ,uVar17,uVar10,in_stack_fffffffffffffef8);
                iVar4 = *(int *)(param_1 + 0xe);
                uVar18 = FUN_002aea60(puVar19 + 2,iVar4);
                uVar11 = (ulong)uVar18;
                local_a0 = param_1[0x43];
                local_e8 = local_a0 + lVar8;
                if (uVar11 < 5) break;
LAB_002b0b4a:
                uVar18 = FUN_002aea60(puVar19 + 4,iVar4);
                uVar11 = uVar18 + uVar11;
                uVar2 = local_e0;
                if ((local_e0 + param_2 < uVar11) &&
                   (uVar2 = uVar11 - param_2, (ulong)uVar18 != local_e0 + param_2)) {
                  uVar2 = local_e0;
                }
              }
            } while( true );
          }
          if ((ulong)param_1[3] < (ulong)(param_2 + *(long *)(local_e8 + 8))) {
LAB_002b1076:
            FUN_002ad360(0,param_1,2,"Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)");
          }
          else {
LAB_002b1033:
            if ((iVar5 != 0) && (param_3 != 4)) {
              *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
              FUN_002b0790(param_1,iVar5,4);
              if ((param_1[0x22] == 0) &&
                 (((param_1[0x21] != 0 && (param_1[0x20] != 0)) && (*(int *)(param_1 + 0x40) != 0)))
                 ) {
                uVar10 = _safe_emalloc(param_1[0x20],1,0);
                param_1[0x22] = uVar10;
                _php_stream_seek(*param_1,param_1[0x21],0);
                uVar9 = _php_stream_read(*param_1,param_1[0x22],param_1[0x20]);
                if (uVar9 < (ulong)param_1[0x20]) {
                  FUN_002ad360(0,param_1,2,"%s","Thumbnail goes IFD boundary or end of file reached"
                              );
                }
                if ((*(int *)(param_1 + 0x40) != 0) && (param_1[0x21] != 0)) {
                  FUN_002adde0(param_1);
                }
              }
            }
            uVar7 = 1;
          }
          goto LAB_002b0815;
        }
        goto LAB_002b080d;
      }
      pcVar13 = "Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)";
    }
    FUN_002ad360(0,param_1,2,pcVar13);
  }
LAB_002b080d:
  uVar7 = 0;
LAB_002b0815:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return uVar7;
LAB_002b0dc2:
  lVar16 = *(long *)(local_a0 + 0x10 + lVar8);
  puVar19 = (ushort *)(lVar16 + lVar14);
  if (iVar4 == 0) {
    uVar17 = *puVar19;
  }
  else {
    uVar17 = CONCAT11((char)*puVar19,*(undefined1 *)((long)puVar19 + 1));
  }
  if ((((uVar17 == 0x8769) || (uVar17 == 0xa005)) || (uVar17 == 0x8825)) || (uVar17 == 0x14a)) {
    if (uVar17 == 0x8769) {
      *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x80;
      uVar10 = 7;
    }
    else {
      if (uVar17 < 0x876a) {
        if (uVar17 == 0x14a) {
          *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x10;
          uVar10 = 4;
        }
LAB_002b0ea7:
        uVar7 = FUN_002aea60(puVar19 + 4);
        *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
        FUN_002b0790(param_1,uVar7,uVar10);
        if ((((uVar17 == 0x14a) && (param_3 != 4)) &&
            ((*(int *)(param_1 + 0x1d) != 0 && ((param_1[0x20] != 0 && (param_1[0x21] != 0)))))) &&
           ((*(int *)(param_1 + 0x40) != 0 && (param_1[0x22] == 0)))) {
          uVar12 = _safe_emalloc(param_1[0x20],1,0);
          param_1[0x22] = uVar12;
          _php_stream_seek(*param_1,param_1[0x21],0);
          uVar9 = _php_stream_read(*param_1,param_1[0x22],param_1[0x20]);
          if (uVar9 < (ulong)param_1[0x20]) {
            FUN_002ad360(0,param_1,2,"%s");
          }
          if ((*(int *)(param_1 + 0x40) != 0) && (param_1[0x21] != 0)) {
            FUN_002adde0(param_1);
          }
        }
        goto LAB_002b0daa;
      }
      if (uVar17 == 0x8825) {
        *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x200;
        uVar10 = 9;
      }
      else {
        if (uVar17 != 0xa005) goto LAB_002b0ea7;
        *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x400;
        uVar10 = 10;
      }
    }
    uVar7 = FUN_002aea60(puVar19 + 4);
    *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
    FUN_002b0790(param_1,uVar7,uVar10);
  }
  else {
    in_stack_fffffffffffffef8 = in_stack_fffffffffffffef8 & 0xffffffff00000000;
    iVar3 = FUN_002af430(param_1,puVar19,lVar16 - param_2,local_e0,0,param_3,
                         in_stack_fffffffffffffef8,puVar15);
    if (iVar3 == 0) goto LAB_002b080d;
  }
LAB_002b0daa:
  lVar14 = lVar14 + 0xc;
  if (lVar14 == lVar1) goto LAB_002b1033;
  local_a0 = param_1[0x43];
  iVar4 = *(int *)(param_1 + 0xe);
  goto LAB_002b0dc2;
}


/* ===================================================================== */
/* CLOSURE: FUN_002aea60  (php_ifd_get32u/s)  @ 0x002aea60              */
/* ===================================================================== */

uint FUN_002aea60(byte *param_1,int param_2)

{
  if (param_2 == 0) {
    return (int)(char)param_1[3] << 0x18 | (uint)param_1[2] << 0x10 | (uint)*param_1 |
           (uint)param_1[1] << 8;
  }
  return (int)(char)*param_1 << 0x18 | (uint)param_1[1] << 0x10 | (uint)param_1[3] |
         (uint)param_1[2] << 8;
}


/* ===================================================================== */
/* CLOSURE: FUN_002ae9a0  (exif_file_sections_add)  @ 0x002ae9a0        */
/* ===================================================================== */

int FUN_002ae9a0(int *param_1,long *param_2,undefined4 param_3,long param_4)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long lVar4;

  iVar1 = *param_1;
  lVar2 = _safe_erealloc(*param_2,(long)(iVar1 + 1),0x18,0);
  *param_2 = lVar2;
  lVar4 = (long)iVar1 * 0x18;
  *(undefined4 *)(lVar2 + lVar4) = 0xffff;
  *(undefined8 *)(*param_2 + 0x10 + lVar4) = 0;
  *(undefined8 *)(*param_2 + 8 + lVar4) = 0;
  uVar3 = 0;
  *param_1 = iVar1 + 1;
  if (param_4 != 0) {
    uVar3 = _safe_emalloc(param_4,1,0);
  }
  *(undefined4 *)(*param_2 + lVar4) = param_3;
  *(undefined8 *)(*param_2 + 0x10 + lVar4) = uVar3;
  *(long *)(*param_2 + 8 + lVar4) = param_4;
  return iVar1;
}


/* ===================================================================== */
/* CLOSURE: FUN_002add10  (exif_file_section_realloc)  @ 0x002add10     */
/* ===================================================================== */

undefined8 FUN_002add10(long param_1,int param_2,undefined8 param_3)

{
  undefined8 uVar1;
  long lVar2;

  if (param_2 < *(int *)(param_1 + 0x210)) {
    lVar2 = (long)param_2 * 0x18;
    uVar1 = _safe_erealloc(*(undefined8 *)(*(long *)(param_1 + 0x218) + 0x10 + lVar2),1,param_3,0);
    *(undefined8 *)(*(long *)(param_1 + 0x218) + 0x10 + lVar2) = uVar1;
    *(undefined8 *)(*(long *)(param_1 + 0x218) + 8 + lVar2) = param_3;
    uVar1 = 0;
  }
  else {
    FUN_002ad360(0,param_1,2,"%s","Illegal reallocating of undefined file section");
    uVar1 = 0xffffffff;
  }
  return uVar1;
}


/* ===================================================================== */
/* CLOSURE: FUN_002adde0  (exif_thumbnail_build)  @ 0x002adde0          */
/* ===================================================================== */

void FUN_002adde0(long param_1)

{
  short sVar1;
  int iVar2;
  undefined1 uVar3;
  undefined1 uVar6;
  int iVar4;
  undefined8 *__src;
  ulong __n;
  undefined4 *puVar5;
  long lVar7;
  uint uVar8;
  long lVar9;
  undefined4 *__dest;
  undefined4 *puVar10;
  void *__dest_00;
  uint *puVar11;
  long lVar12;
  ulong uVar13;
  short *psVar14;
  int iVar15;
  long lVar16;
  long local_58;
  long local_50;

  if ((*(long *)(param_1 + 0x100) != 0) && (*(int *)(param_1 + 0xe8) - 7U < 2)) {
    iVar15 = *(int *)(param_1 + 0x160);
    local_50 = (long)(iVar15 * 0xc + 0xe);
    local_58 = local_50;
    if (0 < iVar15) {
      lVar9 = *(long *)(param_1 + 0x168) + 0x20;
      lVar16 = lVar9;
      lVar12 = *(long *)(param_1 + 0x168);
      while( true ) {
        lVar7 = lVar16;
        iVar4 = *(int *)(&DAT_005644c0 + (ulong)*(ushort *)(lVar12 + 2) * 4) * *(int *)(lVar12 + 4);
        if (4 < iVar4) {
          local_58 = local_58 + iVar4;
        }
        if (lVar7 == (ulong)(iVar15 - 1) * 0x20 + lVar9) break;
        lVar16 = lVar7 + 0x20;
        lVar12 = lVar7;
      }
    }
    __src = (undefined8 *)
            _safe_erealloc(*(undefined8 *)(param_1 + 0x110),1,*(long *)(param_1 + 0x100),local_58);
    *(undefined8 **)(param_1 + 0x110) = __src;
    memmove((void *)((long)__src + local_58),__src,*(size_t *)(param_1 + 0x100));
    *(long *)(param_1 + 0x100) = *(long *)(param_1 + 0x100) + local_58;
    if (*(int *)(param_1 + 0x70) == 0) {
      *__src = 0x8002a4949;
    }
    else {
      *__src = 0x80000002a004d4d;
    }
    uVar6 = (undefined1)((uint)*(undefined4 *)(param_1 + 0x160) >> 8);
    uVar3 = (undefined1)*(undefined4 *)(param_1 + 0x160);
    if (*(int *)(param_1 + 0x70) == 0) {
      *(undefined1 *)((long)__src + 9) = uVar6;
      *(undefined1 *)(__src + 1) = uVar3;
    }
    else {
      *(undefined1 *)(__src + 1) = uVar6;
      *(undefined1 *)((long)__src + 9) = uVar3;
    }
    puVar5 = (undefined4 *)((long)__src + 10);
    if (0 < *(int *)(param_1 + 0x160)) {
      __dest_00 = (void *)((long)__src + 0x12);
      lVar9 = 0;
      do {
        psVar14 = (short *)(lVar9 * 0x20 + *(long *)(param_1 + 0x168));
        iVar15 = *(int *)(&DAT_005644c0 + (ulong)(ushort)psVar14[1] * 4);
        iVar4 = *(int *)(psVar14 + 2);
        sVar1 = *psVar14;
        uVar6 = (undefined1)((ushort)sVar1 >> 8);
        uVar3 = (undefined1)sVar1;
        if ((sVar1 == 0x201) || (sVar1 == 0x111)) {
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)__dest_00 + -7) = uVar6;
            *(undefined1 *)((long)__dest_00 + -8) = uVar3;
          }
          else {
            *(undefined1 *)((long)__dest_00 + -8) = uVar6;
            *(undefined1 *)((long)__dest_00 + -7) = uVar3;
          }
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)__dest_00 + -5) = 0;
            *(undefined1 *)((long)__dest_00 + -6) = 4;
          }
          else {
            *(undefined1 *)((long)__dest_00 + -6) = 0;
            *(undefined1 *)((long)__dest_00 + -5) = 4;
          }
          FUN_002ad7a0((long)__dest_00 + -4,1,*(undefined4 *)(param_1 + 0x70));
          FUN_002ad7a0(__dest_00,local_58,*(undefined4 *)(param_1 + 0x70));
        }
        else {
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)__dest_00 + -7) = uVar6;
            *(undefined1 *)((long)__dest_00 + -8) = uVar3;
          }
          else {
            *(undefined1 *)((long)__dest_00 + -8) = uVar6;
            *(undefined1 *)((long)__dest_00 + -7) = uVar3;
          }
          uVar6 = (undefined1)((ushort)psVar14[1] >> 8);
          uVar3 = (undefined1)psVar14[1];
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)__dest_00 + -5) = uVar6;
            *(undefined1 *)((long)__dest_00 + -6) = uVar3;
          }
          else {
            *(undefined1 *)((long)__dest_00 + -6) = uVar6;
            *(undefined1 *)((long)__dest_00 + -5) = uVar3;
          }
          FUN_002ad7a0((long)__dest_00 + -4,*(undefined4 *)(psVar14 + 2),
                       *(undefined4 *)(param_1 + 0x70));
          iVar2 = *(int *)(param_1 + 0x70);
          __n = (ulong)(uint)(*(int *)(&DAT_005644c0 + (ulong)(ushort)psVar14[1] * 4) *
                             *(int *)(psVar14 + 2));
          uVar13 = 4;
          if (3 < __n) {
            uVar13 = __n;
          }
          puVar5 = (undefined4 *)_safe_emalloc(uVar13,1,0);
          *puVar5 = 0;
          uVar8 = *(uint *)(psVar14 + 2);
          if (uVar8 != 0) {
            sVar1 = psVar14[1];
            if ((sVar1 != 2) && (sVar1 != 7)) {
              if (__n < 2) {
                if ((sVar1 != 1) && (sVar1 != 6)) goto LAB_002ae0a2;
                *(char *)puVar5 = (char)*(undefined4 *)(psVar14 + 0xc);
                goto LAB_002ae17c;
              }
              if ((sVar1 != 6) && (sVar1 != 1)) {
LAB_002ae0a2:
                lVar16 = 0;
                __dest = puVar5;
                do {
                  puVar11 = (uint *)(psVar14 + 0xc);
                  if (uVar8 != 1) {
                    puVar11 = (uint *)(*(long *)(psVar14 + 0xc) + lVar16 * 8);
                  }
                  puVar10 = __dest;
                  switch(sVar1) {
                  case 3:
                  case 8:
                    uVar6 = (undefined1)(*puVar11 >> 8);
                    uVar3 = (undefined1)*puVar11;
                    if (iVar2 == 0) {
                      *(undefined1 *)((long)__dest + 1) = uVar6;
                      *(undefined1 *)__dest = uVar3;
                    }
                    else {
                      *(undefined1 *)__dest = uVar6;
                      *(undefined1 *)((long)__dest + 1) = uVar3;
                    }
                    uVar8 = *(uint *)(psVar14 + 2);
                    puVar10 = (undefined4 *)((long)__dest + 2);
                    break;
                  case 4:
                    uVar13 = (ulong)*puVar11;
                    goto LAB_002ae1b3;
                  case 5:
                    FUN_002ad7a0(__dest,(long)(int)*puVar11,iVar2);
                    uVar13 = (ulong)(int)puVar11[1];
                    goto LAB_002ae153;
                  case 9:
                    uVar13 = (ulong)(int)*puVar11;
LAB_002ae1b3:
                    puVar10 = __dest + 1;
                    FUN_002ad7a0(__dest,uVar13,iVar2);
                    uVar8 = *(uint *)(psVar14 + 2);
                    break;
                  case 10:
                    FUN_002ad7a0(__dest,*puVar11,iVar2);
                    uVar13 = (ulong)puVar11[1];
LAB_002ae153:
                    puVar10 = __dest + 2;
                    FUN_002ad7a0(__dest + 1,uVar13,iVar2);
                    uVar8 = *(uint *)(psVar14 + 2);
                    if (lVar16 + 1U < (ulong)uVar8) goto LAB_002ae12f;
                    goto LAB_002ae17c;
                  case 0xb:
                    puVar10 = __dest + 1;
                    memmove(__dest,psVar14 + 0xc,__n);
                    uVar8 = *(uint *)(psVar14 + 2);
                    break;
                  case 0xc:
                    puVar10 = __dest + 2;
                    memmove(__dest,psVar14 + 0xc,__n);
                    uVar8 = *(uint *)(psVar14 + 2);
                  }
                  if ((ulong)uVar8 <= lVar16 + 1U) goto LAB_002ae17c;
LAB_002ae12f:
                  lVar16 = lVar16 + 1;
                  sVar1 = psVar14[1];
                  __dest = puVar10;
                } while( true );
              }
            }
            memmove(puVar5,*(void **)(psVar14 + 0xc),__n);
          }
LAB_002ae17c:
          iVar15 = iVar15 * iVar4;
          if (iVar15 < 5) {
            memmove(__dest_00,puVar5,4);
          }
          else {
            FUN_002ad7a0(__dest_00,local_50,*(undefined4 *)(param_1 + 0x70));
            memmove((void *)(local_50 + *(long *)(param_1 + 0x110)),puVar5,(long)iVar15);
            local_50 = local_50 + iVar15;
          }
          _efree(puVar5);
        }
        iVar15 = (int)lVar9;
        puVar5 = (undefined4 *)((long)__dest_00 + 4);
        lVar9 = lVar9 + 1;
        __dest_00 = (void *)((long)__dest_00 + 0xc);
      } while (iVar15 + 1 < *(int *)(param_1 + 0x160));
    }
    *puVar5 = 0;
  }
  return;
}


/* ===================================================================== */
/* CLOSURE: FUN_002ad1b0  (exif_get_tagname)  @ 0x002ad1b0              */
/* ===================================================================== */

char * FUN_002ad1b0(uint param_1,char *param_2,uint param_3,ushort *param_4)

{
  ushort uVar1;
  uint uVar2;
  size_t sVar3;
  long in_FS_OFFSET;
  undefined1 auStack_48 [40];
  long local_20;

  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = *param_4;
  uVar2 = (int)param_3 >> 0x1f;
  do {
    if (uVar1 == 0xfffd) {
      if ((param_2 == (char *)0x0) || (param_3 == 0)) {
        param_2 = "";
      }
      else {
        ap_php_snprintf(auStack_48,0x20,"UndefinedTag:0x%04X",param_1);
        php_strlcpy(param_2,auStack_48,(long)(int)((uVar2 ^ param_3) - uVar2));
joined_r0x002ad277:
        if ((int)param_3 < 0) {
          sVar3 = strlen(param_2);
          memset(param_2 + sVar3,0x20,((long)(int)-param_3 + -1) - sVar3);
          param_2[(long)(int)-param_3 + -1] = '\0';
        }
      }
LAB_002ad20d:
      if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
        __stack_chk_fail();
      }
      return param_2;
    }
    if (uVar1 == param_1) {
      if ((param_2 == (char *)0x0) || (param_3 == 0)) {
        param_2 = *(char **)(param_4 + 4);
        goto LAB_002ad20d;
      }
      php_strlcpy(param_2,*(undefined8 *)(param_4 + 4),(long)(int)((uVar2 ^ param_3) - uVar2));
      goto joined_r0x002ad277;
    }
    param_4 = param_4 + 8;
    uVar1 = *param_4;
  } while( true );
}


/* ===================================================================== */
/* CLOSURE: FUN_002ad360  (exif_error_docref, varargs logger)  @ 0x002ad360 */
/* ===================================================================== */

void FUN_002ad360(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,long param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined1 *puVar1;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [32];
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;

  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c8 = &stack0x00000008;
  local_c0 = local_b8;
  local_d0 = 0x20;
  local_cc = 0x30;
  puVar1 = &DAT_008d1aab;
  if (*(undefined1 **)(param_10 + 8) != (undefined1 *)0x0) {
    puVar1 = *(undefined1 **)(param_10 + 8);
  }
  local_98 = param_13;
  local_90 = param_14;
  php_verror(param_9,puVar1,param_11,param_12,&local_d0);
  return;
}


/* ===================================================================== */
/* CLOSURE: FUN_002af430  (exif_process_IFD_TAG)  @ 0x002af430          */
/* ===================================================================== */

undefined8
FUN_002af430(undefined8 *param_1,ushort *param_2,ushort *param_3,ulong param_4,undefined8 param_5,
            uint param_6,int param_7,undefined8 param_8)

{
  char *pcVar1;
  ushort uVar2;
  ushort uVar3;
  char *pcVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined4 uVar8;
  int iVar9;
  ushort *puVar10;
  ulong uVar11;
  undefined8 uVar12;
  ulong uVar13;
  char *pcVar14;
  size_t sVar15;
  undefined8 uVar16;
  long lVar17;
  int iVar18;
  char *pcVar19;
  ushort *puVar20;
  uint uVar21;
  undefined **ppuVar22;
  int iVar23;
  ulong uVar24;
  long lVar25;
  uint uVar26;
  ushort *puVar27;
  long in_FS_OFFSET;
  double dVar28;
  ulong in_stack_fffffffffffffed8;
  undefined8 in_stack_fffffffffffffee0;
  undefined4 uVar30;
  undefined *puVar29;
  ushort *local_f8;
  ushort *local_f0;
  undefined8 local_e0;
  long local_b0;
  ushort local_a8 [16];
  undefined1 local_88 [72];
  long local_40;

  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar19 = "corrupt EXIF header: maximum directory nesting level reached";
  if (100 < *(int *)(param_1 + 0x41)) {
LAB_002af850:
    FUN_002ad360("exif_read_data#error_ifd",param_1,2,pcVar19);
    uVar12 = 0;
    goto LAB_002af762;
  }
  *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
  if (*(int *)(param_1 + 0xe) == 0) {
    uVar2 = *param_2;
    uVar3 = param_2[1];
  }
  else {
    uVar2 = CONCAT11((char)*param_2,*(undefined1 *)((long)param_2 + 1));
    uVar3 = CONCAT11((char)param_2[1],*(undefined1 *)((long)param_2 + 3));
  }
  uVar21 = (uint)uVar3;
  uVar26 = (uint)uVar2;
  iVar5 = FUN_002aea60(param_2 + 2,*(int *)(param_1 + 0xe),param_3,
                       "corrupt EXIF header: maximum directory nesting level reached");
  uVar30 = (undefined4)(in_stack_fffffffffffffed8 >> 0x20);
  if ((0xd < uVar3) || (uVar21 == 0)) {
    uVar12 = FUN_002ad1b0(uVar26,local_88,0xfffffff4,param_8);
    in_stack_fffffffffffffed8 = CONCAT44(uVar30,uVar21);
    uVar21 = 1;
    FUN_002ad360("exif_read_data#error_ifd",param_1,2,
                 "Process tag(x%04X=%s): Illegal format code 0x%04X, suppose BYTE",uVar26,uVar12,
                 in_stack_fffffffffffffed8);
  }
  uVar30 = (undefined4)(in_stack_fffffffffffffed8 >> 0x20);
  if (iVar5 < 0) {
    uVar12 = FUN_002ad1b0(uVar26,local_88,0xfffffff4,param_8);
    FUN_002ad360("exif_read_data#error_ifd",param_1,2,
                 "Process tag(x%04X=%s): Illegal components(%ld)",uVar26,uVar12,
                 CONCAT44(uVar30,iVar5));
    uVar12 = 0;
    goto LAB_002af762;
  }
  uVar24 = (long)iVar5 * (long)*(int *)(&DAT_005644c0 + (long)(int)uVar21 * 4);
  if (0x7fffffff < uVar24) {
    uVar12 = FUN_002ad1b0(uVar26,local_88,0xfffffff4,param_8);
    FUN_002ad360("exif_read_data#error_ifd",param_1,2,"Process tag(x%04X=%s): Illegal byte_count",
                 uVar26,uVar12);
    uVar12 = 0;
    goto LAB_002af762;
  }
  if (uVar24 < 5) {
    puVar10 = (ushort *)0x0;
    local_f8 = param_2 + 4;
  }
  else {
    uVar6 = FUN_002aea60(param_2 + 4,*(undefined4 *)(param_1 + 0xe));
    uVar13 = (ulong)uVar6;
    local_f8 = (ushort *)((long)param_3 + uVar13);
    if ((((param_4 < uVar24) || (param_4 - uVar24 < uVar13)) || (local_f8 < param_2)) ||
       (uVar13 < (ulong)((long)param_2 - (long)param_3))) {
      if ((((ulong)param_1[3] < uVar24) || (param_1[3] - uVar24 < uVar13)) ||
         ((1 < *(int *)(param_1 + 4) - 7U && (*(int *)(param_1 + 4) != 2)))) {
        if (local_f8 < param_2) {
          uVar12 = FUN_002ad1b0(uVar26,local_88,0xfffffff4,param_8);
          FUN_002ad360("exif_read_data#error_ifd",param_1,2,
                       "Process tag(x%04X=%s): Illegal pointer offset(x%04X < x%04X)",uVar26,uVar12,
                       uVar13,param_2);
          uVar12 = 0;
        }
        else {
          uVar12 = FUN_002ad1b0(uVar26,local_88,0xfffffff4,param_8);
          FUN_002ad360("exif_read_data#error_ifd",param_1,2,
                       "Process tag(x%04X=%s): Illegal pointer offset(x%04X + x%04X = x%04X > x%04X)"
                       ,uVar26,uVar12,uVar13,uVar24,uVar13 + uVar24,param_4);
          uVar12 = 0;
        }
        goto LAB_002af762;
      }
      if (uVar24 < 0x21) {
        local_a8[0] = 0;
        local_a8[1] = 0;
        local_a8[2] = 0;
        local_a8[3] = 0;
        local_a8[4] = 0;
        local_a8[5] = 0;
        local_a8[6] = 0;
        local_a8[7] = 0;
        local_a8[8] = 0;
        local_a8[9] = 0;
        local_a8[10] = 0;
        local_a8[0xb] = 0;
        local_a8[0xc] = 0;
        local_a8[0xd] = 0;
        local_a8[0xe] = 0;
        local_a8[0xf] = 0;
        uVar12 = _php_stream_tell(*param_1);
        _php_stream_seek(*param_1,uVar13,0);
        uVar11 = _php_stream_tell(*param_1);
        if (uVar11 != uVar13) goto LAB_002af64b;
        uVar13 = _php_stream_read(*param_1,local_a8,uVar24);
        _php_stream_seek(*param_1,uVar12,0);
        if (uVar13 < uVar24) goto LAB_002b02cd;
        puVar10 = (ushort *)0x0;
        local_f8 = local_a8;
      }
      else {
        puVar10 = (ushort *)_safe_emalloc(uVar24,1,0);
        uVar12 = _php_stream_tell(*param_1);
        _php_stream_seek(*param_1,uVar13,0);
        uVar11 = _php_stream_tell(*param_1);
        if (uVar11 != uVar13) {
          if (puVar10 != (ushort *)0x0) {
            _efree();
          }
LAB_002af64b:
          FUN_002ad360(0,param_1,2,"Wrong file pointer: 0x%08X != 0x%08X",uVar11,uVar13);
          uVar12 = 0;
          goto LAB_002af762;
        }
        uVar13 = _php_stream_read(*param_1,puVar10,uVar24);
        _php_stream_seek(*param_1,uVar12,0);
        local_f8 = puVar10;
        if (uVar13 < uVar24) {
          if (puVar10 != (ushort *)0x0) {
            _efree();
          }
LAB_002b02cd:
          FUN_002ad360(0,param_1,2,"%s","Unexpected end of file reached");
          uVar12 = 0;
          goto LAB_002af762;
        }
      }
    }
    else {
      puVar10 = (ushort *)0x0;
    }
  }
  uVar30 = (undefined4)((ulong)in_stack_fffffffffffffee0 >> 0x20);
  uVar6 = *(uint *)(param_1 + 0x23);
  *(uint *)(param_1 + 0x23) = uVar6 | 4;
  if (param_6 == 4) {
    if (param_1[0x22] == 0) {
      if (uVar26 == 0x117) {
        iVar18 = 8;
        if (*(int *)(param_1 + 4) - 7U < 2) {
          iVar18 = *(int *)(param_1 + 4);
        }
        *(int *)(param_1 + 0x1d) = iVar18;
LAB_002b0368:
        uVar12 = FUN_002aec40(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
        param_1[0x20] = uVar12;
      }
      else if (uVar2 < 0x118) {
        if (uVar26 == 0x101) {
LAB_002afa70:
          uVar12 = FUN_002aec40(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          param_1[0x1f] = uVar12;
        }
        else if (uVar26 == 0x111) {
LAB_002b03aa:
          uVar12 = FUN_002aec40(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          param_1[0x21] = uVar12;
        }
        else if (uVar26 == 0x100) goto LAB_002b031a;
      }
      else if (uVar26 == 0x202) {
        if (*(int *)(param_1 + 0x1d) == 0) {
          *(undefined4 *)(param_1 + 0x1d) = 2;
          goto LAB_002b0368;
        }
      }
      else if (uVar2 < 0x203) {
        if (uVar26 == 0x201) goto LAB_002b03aa;
      }
      else if (uVar26 == 0xa002) {
LAB_002b031a:
        uVar12 = FUN_002aec40(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
        param_1[0x1e] = uVar12;
      }
      else if (uVar26 == 0xa003) goto LAB_002afa70;
    }
  }
  else if ((param_6 & 0xfffffffb) == 3) {
    if (uVar26 == 0x9202) {
LAB_002b01ea:
      if (*(float *)(param_1 + 8) == 0.0) {
        dVar28 = (double)FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
        dVar28 = exp(dVar28 * 0.6931471805599453 * 0.5);
        *(float *)(param_1 + 8) = (float)dVar28;
      }
    }
    else if (uVar26 < 0x9203) {
      if (uVar26 == 0x829a) {
        *(undefined4 *)((long)param_1 + 0x44) = 0xbf800000;
      }
      else if (uVar26 < 0x829b) {
        if (uVar26 == 0x110) {
          uVar12 = _estrdup(local_f8);
          param_1[7] = uVar12;
        }
        else if (uVar2 < 0x111) {
          if (uVar26 == 0x10f) {
            uVar12 = _estrdup(local_f8);
            param_1[6] = uVar12;
          }
        }
        else if (uVar26 == 0x14a) {
          if (uVar21 == 0xd) {
            FUN_002ad360(0,param_1,8,"Skip SUB IFD");
          }
        }
        else if (((uVar26 == 0x8298) && (1 < uVar24)) &&
                (uVar13 = FUN_002ad760(local_f8,uVar24), uVar13 != 0)) {
          if (uVar13 < uVar24 - 1) {
            uVar12 = _estrdup(local_f8);
            param_1[0x19] = uVar12;
            lVar17 = (long)local_f8 + uVar13 + 1;
            uVar12 = _estrdup(lVar17);
            param_1[0x1a] = uVar12;
            spprintf(param_1 + 0x18,0,"%s, %s",local_f8,lVar17);
          }
          else {
            uVar12 = _estrdup(local_f8);
            param_1[0x18] = uVar12;
          }
        }
      }
      else if (uVar26 == 0x8769) {
LAB_002af7d8:
        if (param_7 != 0) {
          if (uVar26 == 0x8825) {
            local_e0 = 9;
            *(uint *)(param_1 + 0x23) = uVar6 | 0x204;
          }
          else if (uVar26 == 0xa005) {
            local_e0 = 10;
            *(uint *)(param_1 + 0x23) = uVar6 | 0x404;
          }
          else if (uVar26 == 0x8769) {
            local_e0 = 7;
            *(uint *)(param_1 + 0x23) = uVar6 | 0x84;
          }
          else {
            local_e0 = 0;
          }
          uVar6 = FUN_002aea60(local_f8,*(undefined4 *)(param_1 + 0xe));
          uVar24 = (ulong)uVar6 + (long)param_3;
          if ((CARRY8((ulong)uVar6,(ulong)param_3)) || ((long)param_3 + param_4 < uVar24)) {
            pcVar19 = "Illegal IFD Pointer";
            goto LAB_002af850;
          }
          uVar12 = FUN_002af110(param_1,uVar24,param_3,param_4,param_5,local_e0);
          if ((int)uVar12 == 0) goto LAB_002af762;
        }
      }
      else if (uVar26 < 0x876a) {
        if (uVar26 == 0x829d) {
          dVar28 = (double)FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          *(float *)(param_1 + 8) = (float)dVar28;
        }
      }
      else {
        if (uVar26 == 0x8825) goto LAB_002af7d8;
        if ((uVar26 == 0x9201) && (*(float *)((long)param_1 + 0x44) == 0.0)) {
          dVar28 = (double)FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          dVar28 = exp(dVar28 * 0.6931471805599453);
          *(float *)((long)param_1 + 0x44) = (float)(1.0 / dVar28);
        }
      }
    }
    else if (uVar26 < 0x9ca0) {
      if (uVar26 < 0x9c9b) {
        if (uVar26 == 0x9206) {
          dVar28 = (double)FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          *(float *)((long)param_1 + 0x6c) = (float)dVar28;
        }
        else if (uVar26 < 0x9207) {
          if (uVar26 == 0x9205) goto LAB_002b01ea;
        }
        else {
          iVar18 = (int)uVar24;
          if (uVar26 == 0x927c) {
            ppuVar22 = &PTR_DAT_00ba7cc0;
            do {
              if (((ppuVar22[1] == (char *)0x0) ||
                  (((char *)param_1[6] != (char *)0x0 &&
                   (iVar7 = strcmp(ppuVar22[1],(char *)param_1[6]), iVar7 == 0)))) &&
                 ((ppuVar22[2] == (char *)0x0 ||
                  (((char *)param_1[7] != (char *)0x0 &&
                   (iVar7 = strcmp(ppuVar22[2],(char *)param_1[7]), iVar7 == 0)))))) {
                uVar30 = (undefined4)((ulong)in_stack_fffffffffffffee0 >> 0x20);
                if (ppuVar22[3] != (char *)0x0) {
                  iVar7 = strncmp(ppuVar22[3],(char *)local_f8,(long)*(int *)(ppuVar22 + 4));
                  uVar30 = (undefined4)((ulong)in_stack_fffffffffffffee0 >> 0x20);
                  if (iVar7 != 0) goto LAB_002b00c9;
                }
                iVar7 = *(int *)(param_1 + 0xe);
                puVar20 = (ushort *)((long)*(int *)((long)ppuVar22 + 0x24) + (long)local_f8);
                *(uint *)(param_1 + 0x23) = uVar6 | 0x2004;
                if (*(int *)(ppuVar22 + 5) == 0) {
                  *(undefined4 *)(param_1 + 0xe) = 0;
LAB_002b040d:
                  uVar2 = *puVar20;
                  iVar9 = 0;
                }
                else {
                  if (*(int *)(ppuVar22 + 5) == 1) {
                    *(undefined4 *)(param_1 + 0xe) = 1;
                    iVar9 = 1;
                  }
                  else {
                    iVar9 = iVar7;
                    if (iVar7 == 0) goto LAB_002b040d;
                  }
                  uVar2 = CONCAT11((char)*puVar20,*(undefined1 *)((long)puVar20 + 1));
                }
                if (*(int *)((long)ppuVar22 + 0x2c) == 1) {
                  iVar23 = (uint)uVar2 * 0xc;
                  local_f0 = local_f8;
                }
                else if (*(int *)((long)ppuVar22 + 0x2c) == 2) {
                  iVar23 = (uint)uVar2 * 0xc;
                  iVar9 = FUN_002aea60(puVar20 + 5,iVar9);
                  local_f0 = (ushort *)((long)((iVar23 + 6) - iVar9) + (long)local_f8);
                }
                else {
                  iVar23 = (uint)uVar2 * 0xc;
                  local_f0 = param_3;
                }
                uVar6 = (uint)uVar2;
                if (iVar23 + 1 < iVar18) {
                  if (uVar6 == 0) goto LAB_002b03dd;
                  puVar27 = puVar20 + 1;
                  goto LAB_002b007f;
                }
                FUN_002ad360("exif_read_data#error_ifd",param_1,2,
                             "Illegal IFD size: 2 + x%04X*12 = x%04X > x%04X",uVar6,iVar23 + 2,
                             uVar24 & 0xffffffff);
                break;
              }
LAB_002b00c9:
              uVar30 = (undefined4)((ulong)in_stack_fffffffffffffee0 >> 0x20);
              ppuVar22 = ppuVar22 + 6;
            } while (ppuVar22 != (undefined **)&DAT_00ba7de0);
          }
          else if (uVar26 == 0x9286) {
            param_1[0x11] = 0;
            puVar20 = local_f8;
            if (iVar18 < 8) {
LAB_002b033a:
              if (iVar18 != 0) {
LAB_002afc09:
                iVar7 = iVar18 + -1;
                if (iVar7 != 0) {
                  pcVar19 = (char *)((long)puVar20 + (long)iVar7);
                  if (*pcVar19 == ' ') {
                    pcVar1 = (char *)((long)puVar20 + (long)iVar7 + -1);
                    pcVar4 = pcVar1;
                    do {
                      pcVar14 = pcVar4;
                      *pcVar19 = '\0';
                      if (pcVar14 == pcVar1 + -(ulong)(iVar18 - 2)) break;
                      pcVar4 = pcVar14 + -1;
                      pcVar19 = pcVar14;
                    } while (*pcVar14 == ' ');
                  }
                }
              }
              uVar24 = FUN_002ad760(puVar20,(long)iVar18);
              if (uVar24 == 0) {
                pcVar19 = (char *)_estrndup(&DAT_008d1aab,1);
                param_1[0xf] = pcVar19;
              }
              else {
                pcVar19 = (char *)_estrndup(puVar20,uVar24 & 0xffffffff);
                param_1[0xf] = pcVar19;
              }
              sVar15 = strlen(pcVar19);
              uVar8 = (int)sVar15;
            }
            else {
              iVar7 = memcmp(local_f8,"UNICODE",8);
              if (iVar7 != 0) {
                iVar7 = memcmp(local_f8,"ASCII",8);
                if (iVar7 == 0) {
LAB_002b0665:
                  uVar12 = _estrdup(puVar20);
                  param_1[0x11] = uVar12;
                  iVar18 = iVar18 + -8;
                  puVar20 = local_f8 + 4;
                  goto LAB_002b033a;
                }
                iVar7 = memcmp(local_f8,&DAT_0056435e,8);
                if (iVar7 == 0) {
                  uVar12 = _estrdup(local_f8);
                  param_1[0x11] = uVar12;
                  local_f0 = local_f8 + 4;
                  uVar12 = param_1[0x17];
                  if (*(int *)(param_1 + 0xe) != 0) {
                    uVar12 = param_1[0x16];
                  }
                  iVar7 = iVar18 + -8;
                  local_e0 = zend_multibyte_fetch_encoding(uVar12);
                  uVar12 = param_1[0x15];
                  goto LAB_002b0580;
                }
                iVar7 = memcmp(local_f8,&DAT_00564367,8);
                if (iVar7 == 0) {
                  puVar20 = (ushort *)"UNDEFINED";
                  goto LAB_002b0665;
                }
                goto LAB_002afc09;
              }
              uVar12 = _estrdup(local_f8);
              param_1[0x11] = uVar12;
              iVar7 = iVar18 + -8;
              local_f0 = local_f8 + 4;
              iVar9 = memcmp(local_f0,&DAT_00562d95,2);
              if (iVar9 == 0) {
                pcVar19 = "UCS-2BE";
                local_f0 = local_f8 + 5;
                iVar7 = iVar18 + -10;
              }
              else {
                iVar9 = memcmp(local_f0,&DAT_00562d98,2);
                if (iVar9 == 0) {
                  pcVar19 = "UCS-2LE";
                  local_f0 = local_f8 + 5;
                  iVar7 = iVar18 + -10;
                }
                else if (*(int *)(param_1 + 0xe) == 0) {
                  pcVar19 = (char *)param_1[0x14];
                }
                else {
                  pcVar19 = (char *)param_1[0x13];
                }
              }
              local_e0 = zend_multibyte_fetch_encoding(pcVar19);
              uVar12 = param_1[0x12];
LAB_002b0580:
              iVar18 = 0;
              uVar12 = zend_multibyte_fetch_encoding(uVar12);
              lVar25 = (long)iVar7;
              lVar17 = zend_multibyte_encoding_converter
                                 (param_1 + 0xf,&local_b0,local_f0,lVar25,uVar12,local_e0);
              if (lVar17 == -1) {
                if (lVar25 != 0) {
                  iVar18 = FUN_002add90(param_1 + 0xf,local_f0,lVar25);
                }
                local_b0 = (long)iVar18;
              }
              uVar8 = (undefined4)local_b0;
            }
            *(undefined4 *)(param_1 + 0x10) = uVar8;
          }
        }
      }
      else {
        lVar17 = _safe_erealloc(param_1[0x1c],(long)(*(int *)(param_1 + 0x1b) + 1),0x18,0);
        iVar18 = *(int *)(param_1 + 0x1b);
        param_1[0x1c] = lVar17;
        *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x1000;
        *(int *)(param_1 + 0x1b) = iVar18 + 1;
        lVar17 = lVar17 + -0x18 + (long)(iVar18 + 1) * 0x18;
        *(uint *)(lVar17 + 0x10) = uVar26;
        uVar12 = param_1[0x14];
        if (*(int *)(param_1 + 0xe) != 0) {
          uVar12 = param_1[0x13];
        }
        uVar12 = zend_multibyte_fetch_encoding(uVar12);
        uVar16 = zend_multibyte_fetch_encoding(param_1[0x12]);
        lVar25 = zend_multibyte_encoding_converter(lVar17,lVar17 + 8,local_f8,uVar24,uVar16,uVar12);
        if (lVar25 == -1) {
          lVar25 = 0;
          if (uVar24 != 0) {
            iVar18 = FUN_002add90(lVar17,local_f8,uVar24);
            lVar25 = (long)iVar18;
          }
          *(long *)(lVar17 + 8) = lVar25;
        }
      }
    }
    else {
      if (uVar26 == 0xa005) goto LAB_002af7d8;
      if (uVar26 < 0xa006) {
        if (uVar26 == 0xa002) {
          uVar12 = FUN_002aec40(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
          param_1[0xc] = uVar12;
        }
      }
      else if (uVar26 == 0xa20e) {
        uVar12 = FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
        param_1[0xb] = uVar12;
      }
      else if (uVar26 == 0xa210) {
        dVar28 = (double)FUN_002aeab0(local_f8,uVar21,*(undefined4 *)(param_1 + 0xe));
        switch((int)dVar28) {
        case 1:
          param_1[9] = 0x4039666666666666;
          break;
        case 2:
          param_1[9] = 0x4039666666666666;
          break;
        case 3:
          param_1[9] = 0x4024000000000000;
          break;
        case 4:
          param_1[9] = 0x3ff0000000000000;
          break;
        case 5:
          param_1[9] = 0x3f50624dd2f1a9fc;
        }
      }
    }
  }
  goto switchD_002afce1_caseD_0;
  while (puVar27 = puVar27 + 6, puVar27 != puVar20 + (ulong)(uVar6 - 1) * 6 + 7) {
LAB_002b007f:
    puVar29 = *ppuVar22;
    in_stack_fffffffffffffed8 = in_stack_fffffffffffffed8 & 0xffffffff00000000;
    iVar18 = FUN_002af430(param_1,puVar27,local_f0,param_4,param_5,0xd,in_stack_fffffffffffffed8,
                          puVar29);
    uVar30 = (undefined4)((ulong)puVar29 >> 0x20);
    if (iVar18 == 0) goto switchD_002afce1_caseD_0;
  }
LAB_002b03dd:
  *(int *)(param_1 + 0xe) = iVar7;
switchD_002afce1_caseD_0:
  uVar12 = FUN_002ad1b0(uVar26,local_88,0x40,param_8);
  FUN_002aedf0(param_1,param_6,uVar12,uVar26,uVar21,iVar5,local_f8,
               CONCAT44(uVar30,*(undefined4 *)(param_1 + 0xe)));
  uVar12 = 1;
  if (puVar10 != (ushort *)0x0) {
    _efree(puVar10);
    uVar12 = 1;
  }
LAB_002af762:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return uVar12;
}

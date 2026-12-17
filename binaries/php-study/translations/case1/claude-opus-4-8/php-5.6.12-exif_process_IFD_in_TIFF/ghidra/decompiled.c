/*
 * Ghidra MCP native decompiler output (verbatim, unmodified).
 * Binary: /binaries/php-study/build/2.4.16/libphp5.so  (PHP 5.6.12 engine, exif statically linked)
 * Arch:   x86:LE:64 (ELF shared object), Ghidra 7.0.0
 *
 * Target function:   FUN_002b2500  == exif_process_IFD_in_TIFF  (@ 0x002b2500)
 * Closure (direct application-defined callees of the target):
 *   FUN_002af580  == php_ifd_get32u           (@ 0x002af580)
 *   FUN_002b0170  == exif_file_sections_add    (@ 0x002b0170)
 *   FUN_002af9d0  == exif_file_sections_realloc (@ 0x002af9d0)
 *   FUN_002aeed0  == exif_get_tagname          (@ 0x002aeed0)
 *   FUN_002b0230  == exif_thumbnail_build (approx) (@ 0x002b0230)
 *   FUN_002af110  == exif_error_docref          (@ 0x002af110)
 *   FUN_002b1160  == exif_process_IFD_TAG        (@ 0x002b1160)
 *
 * None of these internal (static) functions carried a symbol; names above are
 * assigned by analysis from structure/xref, not read from a symbol table.
 */

/* =========================================================================
 * TARGET: FUN_002b2500  (exif_process_IFD_in_TIFF)  @ 0x002b2500
 * ========================================================================= */

undefined4 FUN_002b2500(undefined8 *param_1,long param_2,int param_3)

{
  ushort *puVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  undefined4 uVar7;
  ulong uVar8;
  undefined8 uVar9;
  ulong uVar10;
  ulong uVar11;
  undefined8 uVar12;
  ushort uVar13;
  char *pcVar14;
  ulong extraout_RDX;
  ulong extraout_RDX_00;
  ulong extraout_RDX_01;
  ulong extraout_RDX_02;
  ulong uVar15;
  ulong extraout_RDX_03;
  ushort uVar16;
  uint uVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  undefined *local_e8;
  int local_e0;
  long local_d8;
  ulong local_d0;
  long local_c0;
  ulong local_b8;
  undefined1 local_88 [72];
  long local_40;

  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_e8 = &DAT_00bc5140;
  if ((param_3 != 9) && (local_e8 = &DAT_00bc5360, param_3 == 10)) {
    local_e8 = &DAT_00bc50c0;
  }
  if (*(int *)(param_1 + 0x41) < 0x65) {
    if ((ulong)param_1[3] < param_2 + 2U) {
      pcVar14 = "Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)";
    }
    else {
      iVar2 = FUN_002b0170(param_1 + 0x42,param_1 + 0x43,0x123,2);
      _php_stream_seek(*param_1,param_2,0);
      lVar19 = (long)iVar2 * 0x18;
      _php_stream_read(*param_1,*(undefined8 *)(param_1[0x43] + 0x10 + lVar19),2);
      puVar1 = *(ushort **)(param_1[0x43] + 0x10 + lVar19);
      if (*(int *)(param_1 + 0xe) == 0) {
        uVar13 = *puVar1;
      }
      else {
        uVar13 = *puVar1;
        uVar13 = uVar13 << 8 | uVar13 >> 8;
      }
      uVar17 = (uint)uVar13;
      uVar8 = (ulong)(int)(uVar17 * 0xc + 6);
      if (param_2 + uVar8 <= (ulong)param_1[3]) {
        iVar3 = FUN_002af9d0(param_1,iVar2,uVar8);
        if (iVar3 == 0) {
          _php_stream_read(*param_1,*(long *)(param_1[0x43] + 0x10 + lVar19) + 2,uVar8 - 2);
          local_e0 = *(int *)(param_1 + 0xe);
          local_c0 = param_1[0x43];
          local_d8 = local_c0 + lVar19;
          lVar20 = *(long *)(local_d8 + 0x10);
          iVar3 = FUN_002af580(lVar20 + -4 + uVar8,local_e0);
          uVar7 = 0;
          if (uVar17 != 0) {
            lVar18 = 2;
            local_b8 = 0;
            uVar15 = extraout_RDX;
            local_d0 = uVar8;
            do {
              puVar1 = (ushort *)(lVar20 + lVar18);
              uVar11 = local_d0;
              if (local_e0 == 0) {
                uVar13 = puVar1[1];
                uVar16 = *puVar1;
                uVar5 = (uint)uVar13;
                if (uVar5 < 0xe) goto LAB_002b2743;
LAB_002b27da:
                uVar15 = (ulong)uVar13;
                uVar9 = FUN_002aeed0(uVar16,local_88,0xfffffff4,local_e8);
                FUN_002af110(0,param_1,8,
                             "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE"
                             ,uVar16,uVar9);
                local_e0 = *(int *)(param_1 + 0xe);
                uVar6 = FUN_002af580(puVar1 + 2,local_e0);
                if (4 < uVar6) {
                  local_c0 = param_1[0x43];
                  local_d8 = lVar19 + local_c0;
                  goto LAB_002b2769;
                }
                local_c0 = param_1[0x43];
LAB_002b2894:
                if (uVar16 == 0x106) {
                  if (local_b8 < 9) {
                    uVar10 = 1L << ((byte)local_b8 & 0x3f);
                    if ((uVar10 & 0x16c) == 0) {
                      if ((uVar10 & 0x13) != 0) {
                        local_d8 = lVar19 + local_c0;
                        *(undefined4 *)((long)param_1 + 0x2c) = 0;
                        goto LAB_002b279f;
                      }
                    }
                    else {
                      *(undefined4 *)((long)param_1 + 0x2c) = 1;
                    }
                  }
                }
                else if (uVar16 < 0x107) {
                  if (uVar16 == 0x100) {
LAB_002b2920:
                    *(undefined4 *)(param_1 + 5) = (undefined4)local_b8;
                    local_d8 = lVar19 + local_c0;
                    goto LAB_002b279f;
                  }
                  if (uVar16 == 0x101) {
LAB_002b28b2:
                    *(undefined4 *)((long)param_1 + 0x24) = (undefined4)local_b8;
                  }
                }
                else {
                  if (uVar16 == 0xa002) goto LAB_002b2920;
                  if (uVar16 == 0xa003) goto LAB_002b28b2;
                }
                local_d8 = lVar19 + local_c0;
              }
              else {
                uVar13 = puVar1[1] << 8 | puVar1[1] >> 8;
                uVar16 = *puVar1 << 8 | *puVar1 >> 8;
                uVar5 = (uint)uVar13;
                if (0xd < uVar13) goto LAB_002b27da;
LAB_002b2743:
                iVar4 = FUN_002af580(puVar1 + 2,local_e0,uVar15);
                uVar6 = iVar4 * *(int *)(&DAT_00581ca0 + (long)(int)uVar5 * 4);
                if (uVar6 < 5) {
                  if (uVar5 == 4) {
                    uVar5 = FUN_002af580(puVar1 + 4,local_e0);
                    local_b8 = (ulong)uVar5;
                    uVar15 = extraout_RDX_03;
                  }
                  else {
                    uVar15 = extraout_RDX_00;
                    if (uVar5 < 5) {
                      if (uVar5 == 3) {
                        if (local_e0 == 0) {
                          local_b8 = (ulong)puVar1[4];
                        }
                        else {
                          local_b8 = (ulong)(ushort)(puVar1[4] << 8 | puVar1[4] >> 8);
                        }
                      }
                    }
                    else if (uVar5 == 8) {
                      if (local_e0 == 0) {
                        uVar13 = puVar1[4];
                      }
                      else {
                        uVar13 = puVar1[4] << 8 | puVar1[4] >> 8;
                      }
                      local_b8 = (ulong)(short)uVar13;
                    }
                    else if (uVar5 == 9) {
                      iVar4 = FUN_002af580(puVar1 + 4,local_e0);
                      local_b8 = (ulong)iVar4;
                      uVar15 = extraout_RDX_02;
                    }
                  }
                  goto LAB_002b2894;
                }
LAB_002b2769:
                uVar5 = FUN_002af580(puVar1 + 4,local_e0);
                uVar10 = (ulong)uVar5 + (ulong)uVar6;
                uVar15 = extraout_RDX_01;
                if (((ulong)uVar5 == param_2 + local_d0) &&
                   (uVar11 = uVar10 - param_2, uVar10 <= param_2 + local_d0)) {
                  uVar11 = local_d0;
                }
              }
LAB_002b279f:
              local_d0 = uVar11;
              lVar18 = lVar18 + 0xc;
              if (lVar18 == (ulong)(uVar17 - 1) * 0xc + 0xe) goto LAB_002b2a08;
              lVar20 = *(long *)(local_d8 + 0x10);
            } while( true );
          }
          uVar15 = param_1[3];
          uVar11 = param_2 + *(long *)(local_d8 + 8);
          if (uVar11 <= uVar15) {
LAB_002b2d60:
            if ((iVar3 != 0) && (param_3 != 4)) {
              *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
              FUN_002b2500(param_1,iVar3,4);
              if ((param_1[0x22] == 0) &&
                 (((param_1[0x21] != 0 && (param_1[0x20] != 0)) && (*(int *)(param_1 + 0x40) != 0)))
                 ) {
                uVar9 = _safe_emalloc(param_1[0x20],1,0);
                param_1[0x22] = uVar9;
                _php_stream_seek(*param_1,param_1[0x21],0);
                uVar8 = _php_stream_read(*param_1,param_1[0x22],param_1[0x20]);
                if (uVar8 < (ulong)param_1[0x20]) {
                  FUN_002af110(0,param_1,2,"%s","Thumbnail goes IFD boundary or end of file reached"
                              );
                }
                if ((*(int *)(param_1 + 0x40) != 0) && (param_1[0x21] != 0)) {
                  FUN_002b0230(param_1);
                }
              }
            }
            uVar7 = 1;
            goto LAB_002b258b;
          }
          goto LAB_002b2db0;
        }
        goto LAB_002b2588;
      }
      pcVar14 = "Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)";
    }
    FUN_002af110(0,param_1,2,pcVar14);
  }
LAB_002b2588:
  uVar7 = 0;
LAB_002b258b:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return uVar7;
LAB_002b2a08:
  uVar15 = param_1[3];
  uVar11 = param_2 + *(long *)(local_d8 + 8);
  if (uVar15 < uVar11) {
LAB_002b2db0:
    FUN_002af110(0,param_1,2,"Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)",uVar15,
                 uVar11);
    goto LAB_002b258b;
  }
  if (local_d0 <= uVar8) {
LAB_002b2a99:
    lVar20 = 2;
    uVar9 = 0;
    do {
      lVar18 = *(long *)(local_c0 + 0x10 + lVar19);
      puVar1 = (ushort *)(lVar18 + lVar20);
      if (local_e0 == 0) {
        uVar13 = *puVar1;
      }
      else {
        uVar13 = *puVar1 << 8 | *puVar1 >> 8;
      }
      if ((((uVar13 == 0x8769) || (uVar13 == 0xa005)) || (uVar13 == 0x8825)) || (uVar13 == 0x14a)) {
        if (uVar13 == 0x8769) {
          *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x80;
          uVar9 = 7;
        }
        else {
          if (uVar13 < 0x876a) {
            if (uVar13 == 0x14a) {
              *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x10;
              uVar9 = 4;
            }
LAB_002b2bc6:
            uVar7 = FUN_002af580(puVar1 + 4);
            *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
            FUN_002b2500(param_1,uVar7,uVar9);
            if ((((param_3 != 4) && (uVar13 == 0x14a)) &&
                ((*(int *)(param_1 + 0x1d) != 0 && ((param_1[0x20] != 0 && (param_1[0x21] != 0))))))
               && ((*(int *)(param_1 + 0x40) != 0 && (param_1[0x22] == 0)))) {
              uVar12 = _safe_emalloc(param_1[0x20],1,0);
              param_1[0x22] = uVar12;
              _php_stream_seek(*param_1,param_1[0x21],0);
              uVar8 = _php_stream_read(*param_1,param_1[0x22],param_1[0x20]);
              if (uVar8 < (ulong)param_1[0x20]) {
                FUN_002af110(0,param_1,2,"%s");
              }
              if ((*(int *)(param_1 + 0x40) != 0) && (param_1[0x21] != 0)) {
                FUN_002b0230(param_1);
              }
            }
            goto LAB_002b2b4f;
          }
          if (uVar13 == 0x8825) {
            *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x200;
            uVar9 = 9;
          }
          else {
            if (uVar13 != 0xa005) goto LAB_002b2bc6;
            *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x400;
            uVar9 = 10;
          }
        }
        uVar7 = FUN_002af580(puVar1 + 4);
        *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
        FUN_002b2500(param_1,uVar7,uVar9);
      }
      else {
        iVar2 = FUN_002b1160(param_1,puVar1,lVar18 - param_2,local_d0,0,param_3,0,local_e8);
        if (iVar2 == 0) goto LAB_002b2588;
      }
LAB_002b2b4f:
      lVar20 = lVar20 + 0xc;
      if ((ulong)(uVar17 - 1) * 0xc + 0xe == lVar20) goto LAB_002b2d60;
      local_c0 = param_1[0x43];
      local_e0 = *(int *)(param_1 + 0xe);
    } while( true );
  }
  if (uVar15 < local_d0 + param_2) {
    FUN_002af110(0,param_1,2,"Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)",
                 uVar15,param_2,local_d0);
    goto LAB_002b258b;
  }
  iVar2 = FUN_002af9d0(param_1,iVar2,local_d0);
  if (iVar2 == 0) {
    _php_stream_read(*param_1,uVar8 + *(long *)(param_1[0x43] + 0x10 + lVar19),local_d0 - uVar8);
    local_c0 = param_1[0x43];
    local_e0 = *(int *)(param_1 + 0xe);
    goto LAB_002b2a99;
  }
  goto LAB_002b2588;
}


/* =========================================================================
 * CLOSURE: FUN_002af580  (php_ifd_get32u)  @ 0x002af580
 * ========================================================================= */

uint FUN_002af580(uint *param_1,int param_2)

{
  uint uVar1;

  uVar1 = *param_1;
  if (param_2 == 0) {
    return uVar1;
  }
  return uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
}


/* =========================================================================
 * CLOSURE: FUN_002b0170  (exif_file_sections_add)  @ 0x002b0170
 * ========================================================================= */

int FUN_002b0170(int *param_1,long *param_2,undefined4 param_3,long param_4)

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


/* =========================================================================
 * CLOSURE: FUN_002af9d0  (exif_file_sections_realloc)  @ 0x002af9d0
 * ========================================================================= */

undefined8 FUN_002af9d0(long param_1,int param_2,undefined8 param_3)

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
    FUN_002af110(0,param_1,2,"%s","Illegal reallocating of undefined file section");
    uVar1 = 0xffffffff;
  }
  return uVar1;
}


/* =========================================================================
 * CLOSURE: FUN_002aeed0  (exif_get_tagname)  @ 0x002aeed0
 * ========================================================================= */

uint * FUN_002aeed0(uint param_1,uint *param_2,uint param_3,ushort *param_4)

{
  ushort uVar1;
  uint uVar2;
  uint *puVar3;
  uint *puVar4;
  undefined1 *puVar5;
  long in_FS_OFFSET;
  undefined1 auStack_48 [40];
  long local_20;

  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = *param_4;
  uVar2 = (int)param_3 >> 0x1f;
  while( true ) {
    if (uVar1 == 0xfffd) goto LAB_002aef22;
    if (param_1 == uVar1) break;
    param_4 = param_4 + 8;
    uVar1 = *param_4;
  }
  if ((param_2 == (uint *)0x0) || (param_3 == 0)) {
    param_2 = *(uint **)(param_4 + 4);
    goto LAB_002aef77;
  }
  php_strlcpy(param_2,*(undefined8 *)(param_4 + 4),(long)(int)((uVar2 ^ param_3) - uVar2));
  puVar3 = param_2;
  if (-1 < (int)param_3) goto LAB_002aef77;
  do {
    puVar4 = puVar3 + 1;
    uVar2 = *puVar3 + 0xfefefeff & ~*puVar3 & 0x80808080;
    puVar3 = puVar4;
  } while (uVar2 == 0);
LAB_002aefe9:
  if ((uVar2 & 0x8080) == 0) {
    puVar4 = (uint *)((long)puVar4 + 2);
    uVar2 = uVar2 >> 0x10;
  }
  puVar5 = (undefined1 *)
           ((long)puVar4 + ((-3 - (ulong)CARRY1((byte)uVar2,(byte)uVar2)) - (long)param_2));
  memset((undefined1 *)((long)param_2 + (long)puVar5),0x20,((long)(int)-param_3 + -1) - (long)puVar5
        );
  *(undefined1 *)((long)param_2 + (long)(int)-param_3 + -1) = 0;
LAB_002aef77:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return param_2;
LAB_002aef22:
  if ((param_2 == (uint *)0x0) || (param_3 == 0)) {
    param_2 = (uint *)&DAT_008ed92b;
    goto LAB_002aef77;
  }
  ap_php_snprintf(auStack_48,0x20,"UndefinedTag:0x%04X",param_1);
  php_strlcpy(param_2,auStack_48,(long)(int)((uVar2 ^ param_3) - uVar2));
  puVar3 = param_2;
  if (-1 < (int)param_3) goto LAB_002aef77;
  do {
    puVar4 = puVar3 + 1;
    uVar2 = *puVar3 + 0xfefefeff & ~*puVar3 & 0x80808080;
    puVar3 = puVar4;
  } while (uVar2 == 0);
  goto LAB_002aefe9;
}


/* =========================================================================
 * CLOSURE: FUN_002b0230  (exif_thumbnail_build, approx.)  @ 0x002b0230
 * ========================================================================= */

void FUN_002b0230(long param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined1 uVar5;
  undefined1 uVar7;
  undefined8 *__src;
  uint *puVar6;
  ushort *puVar8;
  short sVar9;
  uint *puVar10;
  long lVar11;
  uint uVar12;
  ulong uVar13;
  ulong __n;
  short *psVar14;
  int iVar15;
  ulong local_70;
  uint *local_68;
  uint *local_60;
  long local_50;
  long local_48;

  if ((*(long *)(param_1 + 0x100) != 0) && (*(int *)(param_1 + 0xe8) - 7U < 2)) {
    iVar15 = *(int *)(param_1 + 0x160);
    local_48 = (long)(iVar15 * 0xc + 0xe);
    local_50 = local_48;
    if (0 < iVar15) {
      puVar8 = (ushort *)(*(long *)(param_1 + 0x168) + 2);
      do {
        if (4 < *(int *)(&DAT_00581ca0 + (ulong)*puVar8 * 4) * *(int *)(puVar8 + 1)) {
          local_50 = local_50 + *(int *)(&DAT_00581ca0 + (ulong)*puVar8 * 4) * *(int *)(puVar8 + 1);
        }
        puVar8 = puVar8 + 0x10;
      } while ((ushort *)(*(long *)(param_1 + 0x168) + 0x22 + (ulong)(iVar15 - 1) * 0x20) != puVar8)
      ;
    }
    __src = (undefined8 *)
            _safe_erealloc(*(undefined8 *)(param_1 + 0x110),1,*(long *)(param_1 + 0x100),local_50);
    *(undefined8 **)(param_1 + 0x110) = __src;
    memmove((void *)((long)__src + local_50),__src,*(size_t *)(param_1 + 0x100));
    *(long *)(param_1 + 0x100) = *(long *)(param_1 + 0x100) + local_50;
    if (*(int *)(param_1 + 0x70) == 0) {
      *__src = 0x8002a4949;
    }
    else {
      *__src = 0x80000002a004d4d;
    }
    uVar7 = (undefined1)((uint)*(undefined4 *)(param_1 + 0x160) >> 8);
    uVar5 = (undefined1)*(undefined4 *)(param_1 + 0x160);
    if (*(int *)(param_1 + 0x70) == 0) {
      *(undefined1 *)((long)__src + 9) = uVar7;
      *(undefined1 *)(__src + 1) = uVar5;
    }
    else {
      *(undefined1 *)(__src + 1) = uVar7;
      *(undefined1 *)((long)__src + 9) = uVar5;
    }
    puVar6 = (uint *)((long)__src + 10);
    if (0 < *(int *)(param_1 + 0x160)) {
      puVar10 = (uint *)((long)__src + 0x12);
      lVar11 = 0;
      do {
        psVar14 = (short *)(lVar11 * 0x20 + *(long *)(param_1 + 0x168));
        sVar9 = *psVar14;
        uVar7 = (undefined1)((ushort)sVar9 >> 8);
        uVar5 = (undefined1)sVar9;
        if ((sVar9 == 0x111) || (sVar9 == 0x201)) {
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)puVar10 + -7) = uVar7;
            *(undefined1 *)(puVar10 + -2) = uVar5;
          }
          else {
            *(undefined1 *)(puVar10 + -2) = uVar7;
            *(undefined1 *)((long)puVar10 + -7) = uVar5;
          }
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)puVar10 + -5) = 0;
            *(undefined1 *)((long)puVar10 + -6) = 4;
            if (*(int *)(param_1 + 0x70) != 0) goto LAB_002b0775;
LAB_002b051a:
            *(undefined1 *)((long)puVar10 + -1) = 0;
            *(undefined1 *)((long)puVar10 + -2) = 0;
            *(undefined1 *)((long)puVar10 + -3) = 0;
            *(undefined1 *)(puVar10 + -1) = 1;
          }
          else {
            *(undefined1 *)((long)puVar10 + -6) = 0;
            *(undefined1 *)((long)puVar10 + -5) = 4;
            if (*(int *)(param_1 + 0x70) == 0) goto LAB_002b051a;
LAB_002b0775:
            *(undefined1 *)(puVar10 + -1) = 0;
            *(undefined1 *)((long)puVar10 + -3) = 0;
            *(undefined1 *)((long)puVar10 + -2) = 0;
            *(undefined1 *)((long)puVar10 + -1) = 1;
          }
          FUN_002af5a0(puVar10,local_50,*(undefined4 *)(param_1 + 0x70));
        }
        else {
          iVar15 = *(int *)(&DAT_00581ca0 + (ulong)(ushort)psVar14[1] * 4);
          iVar1 = *(int *)(psVar14 + 2);
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)puVar10 + -7) = uVar7;
            *(undefined1 *)(puVar10 + -2) = uVar5;
          }
          else {
            *(undefined1 *)(puVar10 + -2) = uVar7;
            *(undefined1 *)((long)puVar10 + -7) = uVar5;
          }
          uVar7 = (undefined1)((ushort)psVar14[1] >> 8);
          uVar5 = (undefined1)psVar14[1];
          if (*(int *)(param_1 + 0x70) == 0) {
            *(undefined1 *)((long)puVar10 + -5) = uVar7;
            *(undefined1 *)((long)puVar10 + -6) = uVar5;
          }
          else {
            *(undefined1 *)((long)puVar10 + -6) = uVar7;
            *(undefined1 *)((long)puVar10 + -5) = uVar5;
          }
          FUN_002af5a0(puVar10 + -1,*(undefined4 *)(psVar14 + 2),*(undefined4 *)(param_1 + 0x70));
          iVar2 = *(int *)(param_1 + 0x70);
          iVar3 = *(int *)(&DAT_00581ca0 + (ulong)(ushort)psVar14[1] * 4);
          iVar4 = *(int *)(psVar14 + 2);
          __n = (ulong)(uint)(iVar3 * iVar4);
          uVar13 = 4;
          if (3 < __n) {
            uVar13 = __n;
          }
          puVar6 = (uint *)_safe_emalloc(uVar13,1,0);
          *puVar6 = 0;
          uVar12 = *(uint *)(psVar14 + 2);
          if (uVar12 != 0) {
            sVar9 = psVar14[1];
            if ((sVar9 != 7) && (sVar9 != 2)) {
              if ((uint)(iVar3 * iVar4) < 2) {
                if ((sVar9 != 1) && (sVar9 != 6)) goto LAB_002b04a5;
                *(char *)puVar6 = (char)*(undefined4 *)(psVar14 + 0xc);
                goto LAB_002b0718;
              }
              if ((sVar9 != 1) && (sVar9 != 6)) {
LAB_002b04a5:
                local_70 = 0;
                local_60 = puVar6;
                if (uVar12 == 1) goto LAB_002b05bd;
LAB_002b04b0:
                local_68 = (uint *)(*(long *)(psVar14 + 0xc) + local_70 * 8);
                do {
                  switch(sVar9) {
                  case 3:
                    uVar12 = *local_68;
                    uVar5 = (undefined1)(uVar12 >> 8);
                    if (iVar2 == 0) {
LAB_002b0810:
                      *(undefined1 *)((long)local_60 + 1) = uVar5;
                      *(char *)local_60 = (char)uVar12;
                    }
                    else {
                      *(undefined1 *)local_60 = uVar5;
                      *(char *)((long)local_60 + 1) = (char)uVar12;
                    }
                    goto LAB_002b067d;
                  case 4:
                    uVar13 = (ulong)*local_68;
                    goto LAB_002b0618;
                  case 5:
                    FUN_002af5a0(local_60,(long)(int)*local_68,iVar2);
                    uVar13 = (ulong)(int)local_68[1];
                    goto LAB_002b05ec;
                  case 8:
                    uVar12 = *local_68;
                    uVar5 = (undefined1)(uVar12 >> 8);
                    if (iVar2 == 0) goto LAB_002b0810;
                    *(undefined1 *)local_60 = uVar5;
                    *(char *)((long)local_60 + 1) = (char)uVar12;
LAB_002b067d:
                    local_60 = (uint *)((long)local_60 + 2);
                    uVar12 = *(uint *)(psVar14 + 2);
                    break;
                  case 9:
                    uVar13 = (ulong)(int)*local_68;
LAB_002b0618:
                    FUN_002af5a0(local_60,uVar13,iVar2);
                    local_60 = local_60 + 1;
                    uVar12 = *(uint *)(psVar14 + 2);
                    break;
                  case 10:
                    FUN_002af5a0(local_60,*local_68,iVar2);
                    uVar13 = (ulong)local_68[1];
LAB_002b05ec:
                    FUN_002af5a0(local_60 + 1,uVar13,iVar2);
                    local_60 = local_60 + 2;
                    uVar12 = *(uint *)(psVar14 + 2);
                    break;
                  case 0xb:
                    *local_60 = *local_68;
                    uVar12 = *(uint *)(psVar14 + 2);
                    local_60 = local_60 + 1;
                    break;
                  case 0xc:
                    *(undefined8 *)local_60 = *(undefined8 *)local_68;
                    uVar12 = *(uint *)(psVar14 + 2);
                    local_60 = local_60 + 2;
                  }
                  local_70 = local_70 + 1;
                  if (uVar12 <= local_70) goto LAB_002b0718;
                  sVar9 = psVar14[1];
                  if (uVar12 != 1) goto LAB_002b04b0;
LAB_002b05bd:
                  local_68 = (uint *)(psVar14 + 0xc);
                } while( true );
              }
            }
            puVar6 = memmove(puVar6,*(void **)(psVar14 + 0xc),__n);
          }
LAB_002b0718:
          iVar15 = iVar15 * iVar1;
          if (iVar15 < 5) {
            *puVar10 = *puVar6;
          }
          else {
            FUN_002af5a0(puVar10,local_48,*(undefined4 *)(param_1 + 0x70));
            memmove((void *)(local_48 + *(long *)(param_1 + 0x110)),puVar6,(long)iVar15);
            local_48 = local_48 + iVar15;
          }
          _efree(puVar6);
        }
        iVar15 = (int)lVar11;
        puVar6 = puVar10 + 1;
        lVar11 = lVar11 + 1;
        puVar10 = puVar10 + 3;
      } while (iVar15 + 1 < *(int *)(param_1 + 0x160));
    }
    *puVar6 = 0;
  }
  return;
}


/* =========================================================================
 * CLOSURE: FUN_002af110  (exif_error_docref)  @ 0x002af110
 * ========================================================================= */

void FUN_002af110(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,long param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined1 *puVar1;
  long in_FS_OFFSET;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  long local_c0;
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
  local_c0 = *(long *)(in_FS_OFFSET + 0x28);
  local_d0 = &stack0x00000008;
  local_c8 = local_b8;
  local_d8 = 0x20;
  local_d4 = 0x30;
  puVar1 = &DAT_008ed92b;
  if (*(undefined1 **)(param_10 + 8) != (undefined1 *)0x0) {
    puVar1 = *(undefined1 **)(param_10 + 8);
  }
  local_98 = param_13;
  local_90 = param_14;
  php_verror(param_9,puVar1,param_11,param_12,&local_d8);
  if (local_c0 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    // WARNING: Subroutine does not return
  __stack_chk_fail();
}


/* =========================================================================
 * CLOSURE: FUN_002b1160  (exif_process_IFD_TAG)  @ 0x002b1160
 * ========================================================================= */

undefined8
FUN_002b1160(undefined8 *param_1,ushort *param_2,ushort *param_3,ulong param_4,undefined8 param_5,
            ulong param_6,int param_7,undefined8 param_8)

{
  undefined8 *puVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  undefined4 uVar6;
  int iVar7;
  undefined8 uVar8;
  ulong uVar9;
  size_t sVar10;
  ushort *puVar11;
  ulong uVar12;
  undefined8 uVar13;
  ulong uVar14;
  char *pcVar15;
  ushort *puVar16;
  undefined **ppuVar17;
  long lVar18;
  ushort uVar19;
  int iVar20;
  ulong uVar21;
  long lVar22;
  uint uVar23;
  ulong uVar24;
  ushort *puVar25;
  long in_FS_OFFSET;
  double dVar26;
  ushort *local_108;
  ushort *local_100;
  ushort *local_f8;
  undefined8 local_e8;
  long local_b0;
  ushort local_a8 [16];
  undefined1 local_88 [72];
  long local_40;

  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar15 = "corrupt EXIF header: maximum directory nesting level reached";
  if (100 < *(int *)(param_1 + 0x41)) {
LAB_002b14b8:
    FUN_002af110("exif_read_data#error_ifd",param_1,2,pcVar15);
    uVar8 = 0;
    goto LAB_002b141c;
  }
  *(int *)(param_1 + 0x41) = *(int *)(param_1 + 0x41) + 1;
  uVar9 = param_6;
  if (*(int *)(param_1 + 0xe) == 0) {
    uVar19 = param_2[1];
    uVar4 = (uint)uVar19;
    uVar23 = (uint)*param_2;
    uVar3 = FUN_002af580(param_2 + 2,0,param_3,
                         "corrupt EXIF header: maximum directory nesting level reached");
    uVar24 = (ulong)uVar3;
    if (uVar19 == 0) goto LAB_002b133d;
LAB_002b11ed:
    if (0xd < uVar4) goto LAB_002b133d;
  }
  else {
    uVar19 = param_2[1];
    uVar2 = *param_2;
    uVar4 = FUN_002af580(param_2 + 2,*(int *)(param_1 + 0xe),param_3,
                         "corrupt EXIF header: maximum directory nesting level reached");
    uVar24 = (ulong)uVar4;
    uVar19 = uVar19 << 8 | uVar19 >> 8;
    uVar4 = (uint)uVar19;
    uVar23 = (uint)(ushort)(uVar2 << 8 | uVar2 >> 8);
    if (uVar19 != 0) goto LAB_002b11ed;
LAB_002b133d:
    uVar9 = FUN_002aeed0(uVar23,local_88,0xfffffff4,param_8);
    FUN_002af110("exif_read_data#error_ifd",param_1,2,
                 "Process tag(x%04X=%s): Illegal format code 0x%04X, suppose BYTE",uVar23,uVar9,
                 uVar4);
    uVar4 = 1;
  }
  if ((int)uVar24 < 0) {
    uVar8 = FUN_002aeed0(uVar23,local_88,0xfffffff4,param_8);
    pcVar15 = "Process tag(x%04X=%s): Illegal components(%ld)";
LAB_002b12ee:
    FUN_002af110("exif_read_data#error_ifd",param_1,2,pcVar15,uVar23,uVar8,uVar24);
    uVar8 = 0;
    goto LAB_002b141c;
  }
  uVar21 = (long)*(int *)(&DAT_00581ca0 + (long)(int)uVar4 * 4) * (long)(int)uVar24;
  if (0x7fffffff < uVar21) {
    uVar8 = FUN_002aeed0(uVar23,local_88,0xfffffff4,param_8);
    FUN_002af110("exif_read_data#error_ifd",param_1,2,"Process tag(x%04X=%s): Illegal byte_count",
                 uVar23,uVar8);
    uVar8 = 0;
    goto LAB_002b141c;
  }
  if (uVar21 < 5) {
    puVar11 = (ushort *)0x0;
    local_f8 = param_2 + 4;
  }
  else {
    uVar3 = FUN_002af580(param_2 + 4,*(undefined4 *)(param_1 + 0xe));
    uVar14 = (ulong)uVar3;
    local_f8 = (ushort *)((long)param_3 + uVar14);
    if ((((param_4 < uVar21) || (param_4 - uVar21 < uVar14)) || (local_f8 < param_2)) ||
       (uVar14 < (ulong)((long)param_2 - (long)param_3))) {
      if ((((ulong)param_1[3] < uVar21) || (param_1[3] - uVar21 < uVar14)) ||
         ((1 < *(int *)(param_1 + 4) - 7U && (*(int *)(param_1 + 4) != 2)))) {
        if (param_2 <= local_f8) {
          uVar8 = FUN_002aeed0(uVar23,local_88,0xfffffff4,param_8);
          FUN_002af110("exif_read_data#error_ifd",param_1,2,
                       "Process tag(x%04X=%s): Illegal pointer offset(x%04X + x%04X = x%04X > x%04X)"
                       ,uVar23,uVar8,uVar14,uVar21,uVar21 + uVar14,param_4);
          uVar8 = 0;
          goto LAB_002b141c;
        }
        uVar8 = FUN_002aeed0(uVar23,local_88,0xfffffff4,param_8);
        pcVar15 = "Process tag(x%04X=%s): Illegal pointer offset(x%04X < x%04X)";
        uVar24 = uVar14;
        goto LAB_002b12ee;
      }
      if (uVar21 < 0x21) {
        local_f8 = local_a8;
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
        uVar8 = _php_stream_tell(*param_1);
        _php_stream_seek(*param_1,uVar14,0);
        uVar12 = _php_stream_tell(*param_1);
        if (uVar14 == uVar12) {
          uVar14 = _php_stream_read(*param_1,local_f8,uVar21);
          _php_stream_seek(*param_1,uVar8,0);
          if (uVar21 <= uVar14) goto LAB_002b1940;
          goto LAB_002b1b98;
        }
      }
      else {
        puVar11 = (ushort *)_safe_emalloc(uVar21,1,0);
        uVar8 = _php_stream_tell(*param_1);
        _php_stream_seek(*param_1,uVar14,0);
        uVar12 = _php_stream_tell(*param_1);
        if (uVar14 == uVar12) {
          uVar14 = _php_stream_read(*param_1,puVar11,uVar21);
          _php_stream_seek(*param_1,uVar8,0);
          local_f8 = puVar11;
          if (uVar21 <= uVar14) goto LAB_002b139c;
          if (puVar11 != (ushort *)0x0) {
            _efree(puVar11);
          }
LAB_002b1b98:
          FUN_002af110(0,param_1,2,"%s","Unexpected end of file reached");
          uVar8 = 0;
          goto LAB_002b141c;
        }
        if (puVar11 != (ushort *)0x0) {
          _efree(puVar11);
        }
      }
      FUN_002af110(0,param_1,2,"Wrong file pointer: 0x%08X != 0x%08X",uVar12,uVar14);
      uVar8 = 0;
      goto LAB_002b141c;
    }
LAB_002b1940:
    puVar11 = (ushort *)0x0;
  }
LAB_002b139c:
  uVar3 = *(uint *)(param_1 + 0x23);
  *(uint *)(param_1 + 0x23) = uVar3 | 4;
  if ((uint)param_6 == 4) {
    if (param_1[0x22] == 0) {
      if (uVar23 == 0x117) {
        iVar20 = *(int *)(param_1 + 4);
        if (1 < iVar20 - 7U) {
          iVar20 = 8;
        }
        *(int *)(param_1 + 0x1d) = iVar20;
LAB_002b206f:
        uVar8 = FUN_002b09e0(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
        param_1[0x20] = uVar8;
      }
      else if (uVar23 < 0x118) {
        if (uVar23 == 0x101) {
LAB_002b16c6:
          uVar8 = FUN_002b09e0(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          param_1[0x1f] = uVar8;
        }
        else if (uVar23 == 0x111) {
LAB_002b203d:
          uVar8 = FUN_002b09e0(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          param_1[0x21] = uVar8;
        }
        else if (uVar23 == 0x100) goto LAB_002b1ffb;
      }
      else if (uVar23 == 0x202) {
        if (*(int *)(param_1 + 0x1d) == 0) {
          *(undefined4 *)(param_1 + 0x1d) = 2;
          goto LAB_002b206f;
        }
      }
      else if (uVar23 < 0x203) {
        if (uVar23 == 0x201) goto LAB_002b203d;
      }
      else if (uVar23 == 0xa002) {
LAB_002b1ffb:
        uVar8 = FUN_002b09e0(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
        param_1[0x1e] = uVar8;
      }
      else if (uVar23 == 0xa003) goto LAB_002b16c6;
    }
  }
  else if (((uint)param_6 & 0xfffffffb) == 3) {
    if (uVar23 == 0x9202) {
LAB_002b1c90:
      if (*(float *)(param_1 + 8) == 0.0) {
        dVar26 = (double)FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
        dVar26 = exp(dVar26 * 0.6931471805599453 * 0.5);
        *(float *)(param_1 + 8) = (float)dVar26;
      }
    }
    else if (uVar23 < 0x9203) {
      if (uVar23 == 0x829a) {
        *(undefined4 *)((long)param_1 + 0x44) = 0xbf800000;
      }
      else if (uVar23 < 0x829b) {
        if (uVar23 == 0x110) {
          uVar8 = _estrdup(local_f8);
          param_1[7] = uVar8;
        }
        else if (uVar23 < 0x111) {
          if (uVar23 == 0x10f) {
            uVar8 = _estrdup(local_f8);
            param_1[6] = uVar8;
          }
        }
        else if (uVar23 == 0x14a) {
          if (uVar4 == 0xd) {
            FUN_002af110(0,param_1,8,"Skip SUB IFD");
          }
        }
        else if (((uVar23 == 0x8298) && (1 < uVar21)) &&
                (uVar9 = FUN_002af540(local_f8,uVar21), uVar9 != 0)) {
          if (uVar9 < uVar21 - 1) {
            uVar8 = _estrdup(local_f8);
            param_1[0x19] = uVar8;
            lVar18 = (long)local_f8 + uVar9 + 1;
            uVar8 = _estrdup(lVar18);
            param_1[0x1a] = uVar8;
            spprintf(param_1 + 0x18,0,"%s, %s",local_f8,lVar18);
          }
          else {
            uVar8 = _estrdup(local_f8);
            param_1[0x18] = uVar8;
          }
        }
      }
      else if (uVar23 == 0x8769) {
LAB_002b1445:
        if (param_7 != 0) {
          if (uVar23 == 0x8825) {
            local_e8 = 9;
            *(uint *)(param_1 + 0x23) = uVar3 | 0x204;
          }
          else if (uVar23 == 0xa005) {
            local_e8 = 10;
            *(uint *)(param_1 + 0x23) = uVar3 | 0x404;
          }
          else if (uVar23 == 0x8769) {
            local_e8 = 7;
            *(uint *)(param_1 + 0x23) = uVar3 | 0x84;
          }
          else {
            local_e8 = 0;
          }
          uVar3 = FUN_002af580(local_f8,*(undefined4 *)(param_1 + 0xe));
          uVar9 = (ulong)uVar3 + (long)param_3;
          if ((CARRY8((ulong)uVar3,(ulong)param_3)) || ((long)param_3 + param_4 < uVar9)) {
            pcVar15 = "Illegal IFD Pointer";
            goto LAB_002b14b8;
          }
          uVar8 = FUN_002b0e50(param_1,uVar9,param_3,param_4,param_5,local_e8);
          if ((int)uVar8 == 0) goto LAB_002b141c;
        }
      }
      else if (uVar23 < 0x876a) {
        if (uVar23 == 0x829d) {
          dVar26 = (double)FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          *(float *)(param_1 + 8) = (float)dVar26;
        }
      }
      else {
        if (uVar23 == 0x8825) goto LAB_002b1445;
        if ((uVar23 == 0x9201) && (*(float *)((long)param_1 + 0x44) == 0.0)) {
          dVar26 = (double)FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          dVar26 = exp(dVar26 * 0.6931471805599453);
          *(float *)((long)param_1 + 0x44) = (float)(1.0 / dVar26);
        }
      }
    }
    else if (uVar23 < 0x9ca0) {
      if (uVar23 < 0x9c9b) {
        if (uVar23 == 0x9206) {
          dVar26 = (double)FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          *(float *)((long)param_1 + 0x6c) = (float)dVar26;
        }
        else if (uVar23 < 0x9207) {
          if (uVar23 == 0x9205) goto LAB_002b1c90;
        }
        else {
          iVar20 = (int)uVar21;
          if (uVar23 == 0x927c) {
            pcVar15 = "Canon";
            ppuVar17 = &PTR_DAT_00bc4a00;
            while ((((pcVar15 != (char *)0x0 &&
                     (((char *)param_1[6] == (char *)0x0 ||
                      (iVar5 = strcmp(pcVar15,(char *)param_1[6]), iVar5 != 0)))) ||
                    ((ppuVar17[2] != (char *)0x0 &&
                     (((char *)param_1[7] == (char *)0x0 ||
                      (iVar5 = strcmp(ppuVar17[2],(char *)param_1[7]), iVar5 != 0)))))) ||
                   ((ppuVar17[3] != (char *)0x0 &&
                    (iVar5 = strncmp(ppuVar17[3],(char *)local_f8,(long)*(int *)(ppuVar17 + 4)),
                    iVar5 != 0))))) {
              if (ppuVar17 + 6 == (undefined **)&DAT_00bc4b20) goto switchD_002b1939_caseD_0;
              pcVar15 = ppuVar17[7];
              ppuVar17 = ppuVar17 + 6;
            }
            puVar16 = (ushort *)((long)*(int *)((long)ppuVar17 + 0x24) + (long)local_f8);
            *(uint *)(param_1 + 0x23) = uVar3 | 0x2004;
            iVar5 = *(int *)(param_1 + 0xe);
            if (*(int *)(ppuVar17 + 5) == 0) {
              *(undefined4 *)(param_1 + 0xe) = 0;
LAB_002b20d8:
              iVar7 = 0;
              uVar19 = *puVar16;
            }
            else {
              if (*(int *)(ppuVar17 + 5) == 1) {
                *(undefined4 *)(param_1 + 0xe) = 1;
                iVar7 = 1;
              }
              else {
                iVar7 = iVar5;
                if (iVar5 == 0) goto LAB_002b20d8;
              }
              uVar19 = *puVar16 << 8 | *puVar16 >> 8;
            }
            uVar3 = (uint)uVar19;
            if (*(int *)((long)ppuVar17 + 0x2c) == 1) {
              local_100 = local_f8;
            }
            else {
              local_100 = param_3;
              if (*(int *)((long)ppuVar17 + 0x2c) == 2) {
                iVar7 = FUN_002af580(puVar16 + 5,iVar7);
                local_100 = (ushort *)((long)(int)((uVar3 * 0xc + 6) - iVar7) + (long)local_f8);
              }
            }
            if ((int)(uVar3 * 0xc + 1) < iVar20) {
              if (uVar3 == 0) goto LAB_002b20c5;
              puVar25 = puVar16 + 1;
              goto LAB_002b1e6f;
            }
            FUN_002af110("exif_read_data#error_ifd",param_1,2,
                         "Illegal IFD size: 2 + x%04X*12 = x%04X > x%04X",uVar3,uVar3 * 0xc + 2,
                         uVar21,uVar9);
          }
          else if (uVar23 == 0x9286) {
            param_1[0x11] = 0;
            if ((long)uVar21 < 8) {
              local_108 = local_f8;
LAB_002b2020:
              lVar18 = 0;
              if (iVar20 != 0) {
LAB_002b1855:
                if ((iVar20 + -1 != 0) &&
                   (pcVar15 = (char *)((long)(iVar20 + -1) + (long)local_108), *pcVar15 == ' ')) {
                  lVar18 = 0;
                  do {
                    pcVar15[lVar18] = '\0';
                    if (lVar18 == -(ulong)(iVar20 - 2)) break;
                    lVar18 = lVar18 + -1;
                  } while (pcVar15[lVar18] == ' ');
                }
                lVar18 = (long)iVar20;
              }
              uVar9 = FUN_002af540(local_108,lVar18);
              if (uVar9 == 0) {
                pcVar15 = (char *)_estrndup(&DAT_008ed92b,1);
                param_1[0xf] = pcVar15;
              }
              else {
                pcVar15 = (char *)_estrndup(local_108,uVar9 & 0xffffffff);
                param_1[0xf] = pcVar15;
              }
              sVar10 = strlen(pcVar15);
              uVar6 = (int)sVar10;
            }
            else {
              iVar5 = memcmp(local_f8,"UNICODE",8);
              if (iVar5 != 0) {
                iVar5 = memcmp(local_f8,"ASCII",8);
                puVar16 = local_f8;
                if (iVar5 == 0) {
LAB_002b2330:
                  uVar8 = _estrdup(puVar16);
                  param_1[0x11] = uVar8;
                  local_108 = local_f8 + 4;
                  iVar20 = iVar20 + -8;
                  goto LAB_002b2020;
                }
                iVar5 = memcmp(local_f8,&DAT_00581b32,8);
                if (iVar5 == 0) {
                  uVar8 = _estrdup(local_f8);
                  param_1[0x11] = uVar8;
                  local_108 = local_f8 + 4;
                  uVar8 = param_1[0x17];
                  if (*(int *)(param_1 + 0xe) != 0) {
                    uVar8 = param_1[0x16];
                  }
                  uVar8 = zend_multibyte_fetch_encoding(uVar8);
                  uVar13 = zend_multibyte_fetch_encoding(param_1[0x15]);
                  lVar22 = (long)(iVar20 + -8);
                  lVar18 = zend_multibyte_encoding_converter
                                     (param_1 + 0xf,&local_b0,local_108,lVar22,uVar13,uVar8);
                  if (lVar18 == -1) {
                    iVar5 = 0;
                    if (iVar20 + -8 != 0) goto LAB_002b2460;
                    goto LAB_002b23f9;
                  }
                  goto LAB_002b22b9;
                }
                iVar5 = memcmp(local_f8,&DAT_00581b3b,8);
                local_108 = local_f8;
                if (iVar5 == 0) {
                  puVar16 = (ushort *)"UNDEFINED";
                  goto LAB_002b2330;
                }
                goto LAB_002b1855;
              }
              uVar8 = _estrdup(local_f8);
              param_1[0x11] = uVar8;
              iVar5 = iVar20 + -8;
              local_108 = local_f8 + 4;
              iVar7 = memcmp(local_108,&DAT_00580532,2);
              if (iVar7 == 0) {
                pcVar15 = "UCS-2BE";
                local_108 = local_f8 + 5;
                iVar5 = iVar20 + -10;
              }
              else {
                iVar7 = memcmp(local_108,&DAT_00580535,2);
                if (iVar7 == 0) {
                  pcVar15 = "UCS-2LE";
                  local_108 = local_f8 + 5;
                  iVar5 = iVar20 + -10;
                }
                else if (*(int *)(param_1 + 0xe) == 0) {
                  pcVar15 = (char *)param_1[0x14];
                }
                else {
                  pcVar15 = (char *)param_1[0x13];
                }
              }
              uVar8 = zend_multibyte_fetch_encoding(pcVar15);
              uVar13 = zend_multibyte_fetch_encoding(param_1[0x12]);
              lVar22 = (long)iVar5;
              lVar18 = zend_multibyte_encoding_converter
                                 (param_1 + 0xf,&local_b0,local_108,lVar22,uVar13,uVar8);
              if (lVar18 == -1) {
                iVar5 = 0;
                if (lVar22 != 0) {
LAB_002b2460:
                  iVar5 = FUN_002afa50(param_1 + 0xf,local_108,lVar22);
                }
LAB_002b23f9:
                local_b0 = (long)iVar5;
              }
LAB_002b22b9:
              uVar6 = (undefined4)local_b0;
            }
            *(undefined4 *)(param_1 + 0x10) = uVar6;
          }
        }
      }
      else {
        lVar18 = _safe_erealloc(param_1[0x1c],(long)(*(int *)(param_1 + 0x1b) + 1),0x18,0);
        iVar20 = *(int *)(param_1 + 0x1b);
        *(uint *)(param_1 + 0x23) = *(uint *)(param_1 + 0x23) | 0x1000;
        param_1[0x1c] = lVar18;
        *(int *)(param_1 + 0x1b) = iVar20 + 1;
        puVar1 = (undefined8 *)(lVar18 + -0x18 + (long)(iVar20 + 1) * 0x18);
        *(uint *)(puVar1 + 2) = uVar23;
        *puVar1 = 0;
        uVar8 = param_1[0x14];
        if (*(int *)(param_1 + 0xe) != 0) {
          uVar8 = param_1[0x13];
        }
        uVar8 = zend_multibyte_fetch_encoding(uVar8);
        uVar13 = zend_multibyte_fetch_encoding(param_1[0x12]);
        lVar18 = zend_multibyte_encoding_converter(puVar1,puVar1 + 1,local_f8,uVar21,uVar13,uVar8);
        if (lVar18 == -1) {
          lVar18 = 0;
          if (uVar21 != 0) {
            iVar20 = FUN_002afa50(puVar1,local_f8,uVar21);
            lVar18 = (long)iVar20;
          }
          puVar1[1] = lVar18;
        }
      }
    }
    else {
      if (uVar23 == 0xa005) goto LAB_002b1445;
      if (uVar23 < 0xa006) {
        if (uVar23 == 0xa002) {
          uVar8 = FUN_002b09e0(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
          param_1[0xc] = uVar8;
        }
      }
      else if (uVar23 == 0xa20e) {
        uVar8 = FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
        param_1[0xb] = uVar8;
      }
      else if (uVar23 == 0xa210) {
        dVar26 = (double)FUN_002b0880(local_f8,uVar4,*(undefined4 *)(param_1 + 0xe));
        switch((int)dVar26) {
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
  goto switchD_002b1939_caseD_0;
  while (puVar25 = puVar25 + 6, puVar16 + (ulong)(uVar3 - 1) * 6 + 7 != puVar25) {
LAB_002b1e6f:
    iVar20 = FUN_002b1160(param_1,puVar25,local_100,param_4,param_5,0xd,0,*ppuVar17);
    if (iVar20 == 0) goto switchD_002b1939_caseD_0;
  }
LAB_002b20c5:
  *(int *)(param_1 + 0xe) = iVar5;
switchD_002b1939_caseD_0:
  uVar8 = FUN_002aeed0(uVar23,local_88,0x40,param_8);
  FUN_002b0b20(param_1,param_6 & 0xffffffff,uVar8,uVar23,uVar4,uVar24,local_f8);
  uVar8 = 1;
  if (puVar11 != (ushort *)0x0) {
    _efree(puVar11);
    uVar8 = 1;
  }
LAB_002b141c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    // WARNING: Subroutine does not return
    __stack_chk_fail();
  }
  return uVar8;
}

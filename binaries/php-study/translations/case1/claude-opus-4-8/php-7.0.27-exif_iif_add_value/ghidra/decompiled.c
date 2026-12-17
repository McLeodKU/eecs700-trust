/*
 * Ghidra MCP native decompiler output (verbatim, unmodified).
 * Binary: /binaries/php-study/build/2.4.29/exif.so  (PHP 7.0.27 exif extension)
 * Arch: x86:LE:64, gcc. Stripped internal symbols (FUN_* = Ghidra-assigned names).
 *
 * TARGET:  FUN_00106520  = exif_iif_add_value  (value-appender; format switch)
 * CLOSURE (application-defined):
 *   FUN_00105630  = exif bounded string length (php-style strnlen)
 *   FUN_00105670  = 32-bit value read w/ optional byte-swap (php_ifd_get32u/swap32)
 *
 * Externs (library; not decompiled here): _safe_erealloc, _safe_emalloc,
 *   _estrdup, _estrndup, strlen.
 * Data referenced: DAT_0010b920 = int[13] format-size table
 *   {0,1,1,2,4,8,1,1,2,4,8,4,8}; DAT_0010a2e9 = "" (empty C string);
 *   switchdataD_0010b77c = inner-switch jump table (format->conversion).
 */

/* ============================ TARGET ============================ */
/* FUN_00106520 : exif_iif_add_value                                */
/* (image_info, section_index, name, tag, format, length, value, motorola_intel) */

void FUN_00106520(long param_1,int param_2,undefined8 param_3,int param_4,int param_5,int param_6,
                 uint *param_7,int param_8)

{
  long lVar1;
  undefined2 *puVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  undefined8 uVar7;
  size_t sVar8;
  ulong uVar9;
  long lVar10;
  uint *puVar11;
  uint *puVar12;
  uint *puVar13;
  byte local_4c;

  if (param_6 < 0) {
    return;
  }
  lVar1 = param_1 + (long)param_2 * 0x10;
  lVar6 = _safe_erealloc(*(undefined8 *)(lVar1 + 0x128),(long)(*(int *)(lVar1 + 0x120) + 1),0x20,0);
  *(long *)(lVar1 + 0x128) = lVar6;
  puVar2 = (undefined2 *)(lVar6 + (long)*(int *)(lVar1 + 0x120) * 0x20);
  *(undefined1 (*) [16])(puVar2 + 4) = (undefined1  [16])0x0;
  *(undefined8 *)(puVar2 + 0xc) = 0;
  *puVar2 = (short)param_4;
  puVar2[1] = (short)param_5;
  *(int *)(puVar2 + 2) = param_6;
  uVar7 = _estrdup(param_3);
  *(undefined8 *)(puVar2 + 8) = uVar7;
  switch(param_5) {
  default:
    *puVar2 = 7;
switchD_001065d3_caseD_1:
    if (param_6 != 0) {
switchD_001065d3_caseD_7:
      if (param_7 == (uint *)0x0) {
LAB_001066e8:
        *(undefined4 *)(puVar2 + 2) = 0;
        uVar7 = _estrdup(&DAT_0010a2e9);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
      }
      else {
        uVar9 = (ulong)param_6;
        if ((param_4 == 0x927c) && (sVar8 = strlen((char *)param_7), sVar8 <= uVar9)) {
          param_6 = (int)sVar8;
          uVar9 = sVar8;
        }
        uVar7 = _estrndup(param_7,uVar9);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
        *(int *)(puVar2 + 2) = param_6;
      }
    }
LAB_00106619:
    local_4c = (byte)param_2;
    *(uint *)(param_1 + 0x118) = *(uint *)(param_1 + 0x118) | 1 << (local_4c & 0x1f);
    *(int *)(lVar1 + 0x120) = *(int *)(lVar1 + 0x120) + 1;
    return;
  case 1:
  case 6:
    goto switchD_001065d3_caseD_1;
  case 2:
    if (param_7 != (uint *)0x0) {
      iVar4 = FUN_00105630(param_7,(long)param_6);
      uVar7 = _estrndup(param_7,(long)iVar4);
      *(int *)(puVar2 + 2) = iVar4;
      *(undefined8 *)(puVar2 + 0xc) = uVar7;
      goto LAB_00106619;
    }
    goto LAB_001066e8;
  case 3:
  case 4:
  case 5:
  case 8:
  case 9:
  case 10:
  case 0xb:
  case 0xc:
    if (param_6 != 0) {
      if (param_6 != 1) {
        uVar7 = _safe_emalloc((long)param_6,8,0);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
      }
      puVar13 = (uint *)(puVar2 + 0xc);
      puVar12 = &switchD_001066ad::switchdataD_0010b77c;
      lVar10 = 0;
      lVar6 = (long)*(int *)(&DAT_0010b920 + (long)param_5 * 4);
      puVar11 = param_7;
      do {
        if (param_6 != 1) {
          puVar13 = (uint *)(*(long *)(puVar2 + 0xc) + lVar10 * 8);
        }
        if (param_5 - 3U < 10) {
          switch((long)(int)puVar12[param_5 - 3U] + (long)puVar12) {
          case 0x106738:
            uVar5 = FUN_00105670(puVar11,param_8);
            *puVar13 = uVar5;
            uVar5 = FUN_00105670(puVar11 + 1,param_8);
            puVar13[1] = uVar5;
            break;
          case 0x106780:
            uVar5 = FUN_00105670(puVar11,param_8);
            *puVar13 = uVar5;
            break;
          case 0x1067a0:
            *puVar13 = *param_7;
          case 0x1067ae:
            *(undefined8 *)puVar13 = *(undefined8 *)param_7;
            break;
          case 0x1067c0:
            uVar3 = (ushort)*puVar11;
            if (param_8 != 0) {
              uVar3 = uVar3 << 8 | uVar3 >> 8;
            }
            *puVar13 = (int)(short)uVar3;
            break;
          case 0x1067e0:
            uVar3 = (ushort)*puVar11;
            if (param_8 != 0) {
              uVar3 = uVar3 << 8 | uVar3 >> 8;
            }
            *puVar13 = (uint)uVar3;
          }
        }
        lVar10 = lVar10 + 1;
        puVar11 = (uint *)((long)puVar11 + lVar6);
      } while (lVar10 != param_6);
    }
    goto LAB_00106619;
  case 7:
    goto switchD_001065d3_caseD_7;
  }
}

/* ======================= CLOSURE (app-defined) ======================= */
/* FUN_00105630 : exif bounded string length (php-style strnlen)         */

long FUN_00105630(char *param_1,long param_2)

{
  long lVar1;
  long lVar2;

  lVar2 = 0;
  if (((param_1 != (char *)0x0) && (param_2 != 0)) && (*param_1 != '\0')) {
    lVar1 = 1;
    while (lVar2 = lVar1, param_2 != lVar2) {
      lVar1 = lVar2 + 1;
      if (param_1[lVar2] == '\0') {
        return lVar2;
      }
    }
  }
  return lVar2;
}

/* FUN_00105670 : 32-bit read with optional byte-swap (php_ifd_get32u / swap32) */

uint FUN_00105670(uint *param_1,int param_2)

{
  uint uVar1;
  uint uVar2;

  uVar1 = *param_1;
  uVar2 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
  if (param_2 == 0) {
    uVar2 = uVar1;
  }
  return uVar2;
}

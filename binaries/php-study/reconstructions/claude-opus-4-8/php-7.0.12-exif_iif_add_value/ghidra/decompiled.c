/*
 * Ghidra native decompiler output (verbatim) for BugSpray Q1.
 * Binary: /binaries/php-study/build/2.4.23/exif.so  (PHP 7.0.12 exif extension)
 * Target: exif_iif_add_value == FUN_00105df0 @ 0x00105df0
 * Closure (application-defined callees):
 *   FUN_00104f40 @ 0x00104f40  (php_strnlen)
 *   FUN_00104f80 @ 0x00104f80  (php_ifd_get32u byte-swap helper)
 *
 * Data references used by the target:
 *   DAT_0010bb40 : php_tiff_bytes_per_format table (int[14])
 *                  = {0,1,1,2,4,8,1,1,2,4,8,4,8,1}
 *   DAT_0010a4cc : empty string ""  (first byte 0x00)
 *
 * The text below is exactly what Ghidra's decompiler returned; it is NOT a
 * Claude reconstruction and has not been renamed, cleaned up, or corrected.
 */

/* ============================ TARGET ============================ */
/* exif_iif_add_value */
void FUN_00105df0(long param_1,int param_2,undefined8 param_3,int param_4,int param_5,int param_6,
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
  long local_70;
  uint *local_68;
  uint *local_60;
  byte local_54;

  if (param_6 < 0) {
    return;
  }
  lVar1 = param_1 + (long)param_2 * 0x10;
  lVar6 = _safe_erealloc(*(undefined8 *)(lVar1 + 0x128),(long)(*(int *)(lVar1 + 0x120) + 1),0x20,0);
  *(long *)(lVar1 + 0x128) = lVar6;
  puVar2 = (undefined2 *)(lVar6 + (long)*(int *)(lVar1 + 0x120) * 0x20);
  *(undefined8 *)(puVar2 + 4) = 0;
  *(undefined8 *)(puVar2 + 8) = 0;
  *(undefined8 *)(puVar2 + 0xc) = 0;
  *puVar2 = (short)param_4;
  puVar2[1] = (short)param_5;
  *(int *)(puVar2 + 2) = param_6;
  uVar7 = _estrdup(param_3);
  *(undefined8 *)(puVar2 + 8) = uVar7;
  switch(param_5) {
  default:
    *puVar2 = 7;
switchD_00105eaa_caseD_1:
    if (param_6 != 0) {
switchD_00105eaa_caseD_7:
      if (param_7 == (uint *)0x0) {
LAB_00106140:
        *(undefined4 *)(puVar2 + 2) = 0;
        uVar7 = _estrdup(&DAT_0010a4cc);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
      }
      else {
        uVar9 = (ulong)param_6;
        if ((param_4 == 0x927c) && (sVar8 = strlen((char *)param_7), sVar8 <= uVar9)) {
          param_6 = (int)sVar8;
          uVar9 = (ulong)param_6;
        }
        uVar7 = _estrndup(param_7,uVar9);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
        *(int *)(puVar2 + 2) = param_6;
      }
    }
LAB_00105f19:
    local_54 = (byte)param_2;
    *(uint *)(param_1 + 0x118) = *(uint *)(param_1 + 0x118) | 1 << (local_54 & 0x1f);
    *(int *)(lVar1 + 0x120) = *(int *)(lVar1 + 0x120) + 1;
    return;
  case 1:
  case 6:
    goto switchD_00105eaa_caseD_1;
  case 2:
    if (param_7 != (uint *)0x0) {
      iVar4 = FUN_00104f40(param_7,(long)param_6);
      uVar7 = _estrndup(param_7,(long)iVar4);
      *(int *)(puVar2 + 2) = iVar4;
      *(undefined8 *)(puVar2 + 0xc) = uVar7;
      goto LAB_00105f19;
    }
    goto LAB_00106140;
  case 3:
  case 4:
  case 5:
  case 8:
  case 9:
  case 10:
  case 0xb:
  case 0xc:
    if (param_6 != 0) {
      lVar6 = 1;
      if (param_6 != 1) {
        lVar6 = (long)param_6;
        uVar7 = _safe_emalloc(lVar6,8,0);
        *(undefined8 *)(puVar2 + 0xc) = uVar7;
      }
      local_60 = (uint *)(puVar2 + 0xc);
      iVar4 = *(int *)(&DAT_0010bb40 + (long)param_5 * 4);
      local_70 = 0;
      local_68 = param_7 + 1;
      do {
        if (param_6 != 1) {
          local_60 = (uint *)(*(long *)(puVar2 + 0xc) + local_70 * 8);
        }
        switch(param_5) {
        case 3:
          if (param_8 == 0) {
            uVar5 = (uint)(ushort)local_68[-1];
          }
          else {
            uVar5 = (uint)(ushort)((ushort)local_68[-1] << 8 | (ushort)local_68[-1] >> 8);
          }
          goto LAB_0010610c;
        case 4:
        case 9:
          uVar5 = FUN_00104f80(local_68 + -1,param_8);
          *local_60 = uVar5;
          break;
        case 5:
        case 10:
          uVar5 = FUN_00104f80(local_68 + -1,param_8);
          *local_60 = uVar5;
          uVar5 = FUN_00104f80(local_68,param_8);
          local_60[1] = uVar5;
          break;
        case 8:
          if (param_8 == 0) {
            uVar3 = (ushort)local_68[-1];
          }
          else {
            uVar3 = (ushort)local_68[-1] << 8 | (ushort)local_68[-1] >> 8;
          }
          uVar5 = (uint)(short)uVar3;
LAB_0010610c:
          *local_60 = uVar5;
          break;
        case 0xb:
          *local_60 = *param_7;
        case 0xc:
          *(undefined8 *)local_60 = *(undefined8 *)param_7;
        }
        local_70 = local_70 + 1;
        local_68 = (uint *)((long)local_68 + (long)iVar4);
      } while (local_70 != lVar6);
    }
    goto LAB_00105f19;
  case 7:
    goto switchD_00105eaa_caseD_7;
  }
}


/* ============================ CLOSURE ============================ */
/* php_strnlen */
long FUN_00104f40(char *param_1,long param_2)

{
  long lVar1;
  long lVar2;

  lVar2 = 0;
  if (((param_1 != (char *)0x0) && (param_2 != 0)) && (*param_1 != '\0')) {
    lVar1 = 1;
    while (lVar2 = lVar1, lVar2 != param_2) {
      lVar1 = lVar2 + 1;
      if (param_1[lVar2] == '\0') {
        return lVar2;
      }
    }
  }
  return lVar2;
}

/* php_ifd_get32u (conditional byte swap of a 32-bit value) */
uint FUN_00104f80(uint *param_1,int param_2)

{
  uint uVar1;

  uVar1 = *param_1;
  if (param_2 == 0) {
    return uVar1;
  }
  return uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
}

/* Ghidra native decompiler output - DO NOT EDIT.
 * Program: apache2 (Apache httpd 2.4.16, amd64, stripped, dbgsym available)
 * Ghidra version: 7.0.0 (MCP backend)
 * Target function: ap_strcmp_match @ 0x00139c70 (image base 0x00100000; file offset 0x39c70)
 *
 * Closure: the target is recursive (calls only itself) and references no
 * application-defined callees, no globals, and no non-primitive types.
 * Therefore this file contains exactly one function.
 */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  char cVar1;
  long lVar2;
  int iVar3;
  char *pcVar4;
  ulong uVar5;
  char *pcVar6;
  long lVar7;

  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar7 = 0;
LAB_00139d62:
    return (ulong)(param_1[lVar7] != '\0');
  }
  if (*param_1 == '\0') {
    iVar3 = 0;
joined_r0x00139cfd:
    if (cVar1 != '*') {
      return 0xffffffff;
    }
  }
  else {
    if (cVar1 != '*') {
      if ((*param_1 == cVar1) || (cVar1 == '?')) {
        lVar7 = 0;
        iVar3 = 0;
        do {
          cVar1 = param_2[lVar7 + 1];
          iVar3 = iVar3 + 1;
          if (cVar1 == '\0') {
            lVar7 = (long)iVar3;
            goto LAB_00139d62;
          }
          lVar2 = lVar7 + 1;
          if (param_1[lVar2] == '\0') goto joined_r0x00139cfd;
          if (cVar1 == '*') goto LAB_00139cc9;
          lVar7 = lVar7 + 1;
        } while ((cVar1 == param_1[lVar2]) || (cVar1 == '?'));
      }
      return 1;
    }
    iVar3 = 0;
  }
LAB_00139cc9:
  pcVar6 = param_2 + (long)iVar3 + 1;
  do {
    pcVar4 = pcVar6;
    pcVar6 = pcVar4 + 1;
  } while (*pcVar4 == '*');
  uVar5 = 0;
  pcVar6 = param_1 + iVar3;
  if (*pcVar4 != '\0') {
    do {
      if (*pcVar6 == '\0') {
        return 0xffffffff;
      }
      uVar5 = ap_strcmp_match(pcVar6,pcVar4);
      pcVar6 = pcVar6 + 1;
    } while ((int)uVar5 == 1);
  }
  return uVar5;
}

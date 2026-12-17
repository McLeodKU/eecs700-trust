/*
 * Ghidra native decompiler output (C-like), preserved verbatim.
 * Program : apache2 (Apache httpd 2.4.29, Debian 2.4.29-2, amd64)
 * Binary  : /binaries/apache2-study/build/2.4.29/rootfs/usr/sbin/apache2
 * Target  : ap_strcmp_match @ 001387a0  (image base 0x100000; file offset 0x387a0)
 * Closure : none (self-recursive; no application-defined callees, structs, or globals)
 * Ghidra version: 7.0.0
 */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  long lVar1;
  char *pcVar2;
  ulong uVar3;
  char cVar4;
  char cVar5;
  char *pcVar6;
  long lVar7;

  cVar5 = *param_2;
  cVar4 = *param_1;
  if (cVar5 == '\0') {
LAB_00138858:
    return (ulong)(cVar4 != '\0');
  }
  if (cVar4 == '\0') {
    lVar7 = 0;
LAB_00138808:
    if (cVar5 != '*') {
      return 0xffffffff;
    }
  }
  else {
    if (cVar5 != '*') {
      if ((cVar5 == '?') || (cVar5 == cVar4)) {
        lVar1 = 1;
        do {
          cVar5 = param_2[lVar1];
          lVar7 = (long)(int)lVar1;
          cVar4 = param_1[lVar1];
          if (cVar5 == '\0') goto LAB_00138858;
          if (cVar4 == '\0') goto LAB_00138808;
          if (cVar5 == '*') goto LAB_0013880d;
          lVar1 = lVar1 + 1;
        } while ((cVar5 == '?') || (cVar5 == cVar4));
      }
      return 1;
    }
    lVar7 = 0;
  }
LAB_0013880d:
  pcVar6 = param_2 + lVar7 + 1;
  do {
    pcVar2 = pcVar6;
    pcVar6 = pcVar2 + 1;
  } while (*pcVar2 == '*');
  uVar3 = 0;
  pcVar6 = param_1 + lVar7;
  if (*pcVar2 != '\0') {
    do {
      if (*pcVar6 == '\0') {
        return 0xffffffff;
      }
      uVar3 = ap_strcmp_match(pcVar6,pcVar2);
      pcVar6 = pcVar6 + 1;
    } while ((int)uVar3 == 1);
  }
  return uVar3;
}

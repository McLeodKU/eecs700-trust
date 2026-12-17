/*
 * BugSpray Q2, Case 1 -- Apache httpd 2.4.9, function-scoped.
 * GhidraMCP native decompiler output (Ghidra 12.1.3), preserved verbatim.
 *
 * Program:  apache2 (ELF shared object, x86:LE:64)
 * Binary:   /binaries/apache2-study/build/2.4.9/rootfs/usr/sbin/apache2
 *
 * Target function: ap_strcmp_match @ 001397e0
 * Closure callees (application-defined): NONE -- the function's only callee is
 *   itself (direct recursion at 0013988a). No other application functions,
 *   structs, or globals are referenced. The entire closure is this one function.
 *
 * Decompilation status: ap_strcmp_match -> SUCCESS
 */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  char cVar1;
  char *pcVar2;
  ulong uVar3;
  char cVar4;
  long lVar5;
  char *pcVar6;
  int iVar7;

  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar5 = 0;
LAB_001398bb:
    return (ulong)(param_1[lVar5] != '\0');
  }
  cVar4 = *param_1;
  if (cVar4 == '\0') {
    iVar7 = 0;
joined_r0x0013986d:
    if (cVar1 != '*') {
      return 0xffffffff;
    }
  }
  else if (cVar1 == '*') {
    iVar7 = 0;
  }
  else {
    lVar5 = 0;
    iVar7 = 0;
    do {
      if ((cVar1 != '?') && (cVar1 != cVar4)) {
        return 1;
      }
      cVar1 = param_2[lVar5 + 1];
      iVar7 = iVar7 + 1;
      if (cVar1 == '\0') {
        lVar5 = (long)iVar7;
        goto LAB_001398bb;
      }
      cVar4 = param_1[lVar5 + 1];
      if (cVar4 == '\0') goto joined_r0x0013986d;
      lVar5 = lVar5 + 1;
    } while (cVar1 != '*');
  }
  pcVar6 = param_2 + (long)iVar7 + 1;
  do {
    pcVar2 = pcVar6;
    pcVar6 = pcVar2 + 1;
  } while (*pcVar2 == '*');
  uVar3 = 0;
  pcVar6 = param_1 + iVar7;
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

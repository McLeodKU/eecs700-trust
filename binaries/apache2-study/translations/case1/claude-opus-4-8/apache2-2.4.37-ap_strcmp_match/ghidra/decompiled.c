/*
 * Ghidra native decompiler output (GhidraMCP 7.0.0), preserved verbatim.
 * Program: apache2 (Apache httpd 2.4.37, Debian 2.4.37-1, amd64)
 * Target function: ap_strcmp_match @ 0x00139e40 (image base 0x00100000; dyn-sym offset 0x39e40)
 *
 * Closure: the target is self-recursive and calls no application-defined
 * helper functions, references no globals, and touches no composite types.
 * The only callee is ap_strcmp_match itself. No additional functions decompiled.
 */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  char cVar1;
  char cVar2;
  char *pcVar3;
  long lVar4;
  ulong uVar5;
  char *pcVar6;
  long lVar7;

  cVar1 = *param_2;
  cVar2 = *param_1;
  if (cVar1 == '\0') {
    return (ulong)(cVar2 != '\0');
  }
  if ((cVar1 != '*') && (cVar2 == '\0')) {
    return 0xffffffff;
  }
  if (cVar1 == '*') {
    lVar7 = 0;
LAB_00139eb0:
    pcVar3 = param_2 + lVar7 + 1;
    do {
      pcVar6 = pcVar3;
      pcVar3 = pcVar6 + 1;
    } while (*pcVar6 == '*');
    uVar5 = 0;
    if (*pcVar6 != '\0') {
      cVar1 = param_1[lVar7];
      pcVar3 = param_1 + lVar7;
      while( true ) {
        if (cVar1 == '\0') {
          return 0xffffffff;
        }
        uVar5 = ap_strcmp_match(pcVar3,pcVar6);
        if ((int)uVar5 != 1) break;
        cVar1 = pcVar3[1];
        pcVar3 = pcVar3 + 1;
      }
      return uVar5;
    }
  }
  else {
    if ((cVar1 == cVar2) || (cVar1 == '?')) {
      lVar4 = 1;
      do {
        cVar1 = param_2[lVar4];
        lVar7 = (long)(int)lVar4;
        cVar2 = param_1[lVar4];
        if (cVar1 == '\0') {
          return (ulong)(cVar2 != '\0');
        }
        if ((cVar2 == '\0') && (cVar1 != '*')) {
          return 0xffffffff;
        }
        if (cVar1 == '*') goto LAB_00139eb0;
        lVar4 = lVar4 + 1;
      } while ((cVar1 == cVar2) || (cVar1 == '?'));
    }
    uVar5 = 1;
  }
  return uVar5;
}

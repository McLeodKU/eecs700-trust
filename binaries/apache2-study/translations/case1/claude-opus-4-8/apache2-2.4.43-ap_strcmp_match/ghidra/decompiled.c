/*
 * GhidraMCP native decompiler output (verbatim, not edited).
 * Program: apache2 (Apache httpd 2.4.43, amd64, PIE, stripped + .dynsym names)
 * Target function: ap_strcmp_match @ 0013a060 (file offset 0x3a060)
 * Ghidra 7.0.0 ; language x86:LE:64:default ; base 0x00100000
 *
 * Closure: the only callee of ap_strcmp_match is ap_strcmp_match itself
 * (direct recursion). No application-defined callees, structs, or globals.
 */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  ulong uVar3;
  long lVar4;
  char cVar5;

  cVar5 = *param_2;
  if (cVar5 == '\0') {
    return (ulong)(*param_1 != '\0');
  }
  lVar4 = 0;
  while( true ) {
    if (param_1[lVar4] == '\0') break;
    if (cVar5 == '*') goto LAB_0013a088;
    if ((param_1[lVar4] != cVar5) && (cVar5 != '?')) {
      return 1;
    }
    lVar4 = lVar4 + 1;
    cVar5 = param_2[lVar4];
    if (cVar5 == '\0') {
      return (ulong)(param_1[lVar4] != '\0');
    }
  }
  if (cVar5 != '*') {
    return 0xffffffff;
  }
LAB_0013a088:
  pcVar1 = param_2 + (long)(int)lVar4 + 1;
  do {
    pcVar2 = pcVar1;
    pcVar1 = pcVar2 + 1;
  } while (*pcVar2 == '*');
  if (*pcVar2 == '\0') {
    return 0;
  }
  cVar5 = param_1[(int)lVar4];
  pcVar1 = param_1 + (int)lVar4;
  while( true ) {
    if (cVar5 == '\0') {
      return 0xffffffff;
    }
    uVar3 = ap_strcmp_match(pcVar1,pcVar2);
    if ((int)uVar3 != 1) break;
    cVar5 = pcVar1[1];
    pcVar1 = pcVar1 + 1;
  }
  return uVar3;
}

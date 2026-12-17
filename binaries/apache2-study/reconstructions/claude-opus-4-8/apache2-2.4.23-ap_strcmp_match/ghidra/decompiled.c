/* Ghidra native decompiler output - apache2 2.4.23 (x86:LE:64) */
/* Target function: ap_strcmp_match @ 0x00135e50 (size 219 bytes) */
/* Closure: self-recursive only; no application-defined callees, no globals. */
/* Preserved verbatim as returned by Ghidra MCP; not cleaned up or corrected. */

ulong ap_strcmp_match(char *param_1,char *param_2)

{
  char cVar1;
  long lVar2;
  char *pcVar3;
  ulong uVar4;
  char *pcVar5;
  long lVar6;

  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar2 = 0;
LAB_00135f22:
    return (ulong)(param_1[lVar2] != '\0');
  }
  if (*param_1 == '\0') {
    lVar6 = 0;
    if (cVar1 != '*') {
      return 0xffffffff;
    }
  }
  else {
    if (cVar1 != '*') {
      if ((cVar1 == '?') || (*param_1 == cVar1)) {
        lVar2 = 1;
        do {
          cVar1 = param_2[lVar2];
          lVar6 = (long)(int)lVar2;
          if (cVar1 == '\0') goto LAB_00135f22;
          pcVar5 = param_1 + lVar2;
          if (*pcVar5 == '\0') {
            if (cVar1 != '*') {
              return 0xffffffff;
            }
            goto LAB_00135e9c;
          }
          if (cVar1 == '*') goto LAB_00135e9c;
          lVar2 = lVar2 + 1;
        } while ((cVar1 == *pcVar5) || (cVar1 == '?'));
      }
      return 1;
    }
    lVar6 = 0;
  }
LAB_00135e9c:
  pcVar5 = param_2 + lVar6 + 1;
  do {
    pcVar3 = pcVar5;
    pcVar5 = pcVar3 + 1;
  } while (*pcVar3 == '*');
  uVar4 = 0;
  pcVar5 = param_1 + lVar6;
  if (*pcVar3 != '\0') {
    do {
      if (*pcVar5 == '\0') {
        return 0xffffffff;
      }
      uVar4 = ap_strcmp_match(pcVar5,pcVar3);
      pcVar5 = pcVar5 + 1;
    } while ((int)uVar4 == 1);
  }
  return uVar4;
}

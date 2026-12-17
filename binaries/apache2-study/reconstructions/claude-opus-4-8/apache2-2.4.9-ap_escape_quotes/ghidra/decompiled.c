/*
 * Ghidra native decompiler output (verbatim) for the BugSpray Q1 slice.
 * Target: ap_escape_quotes @ 0013b9a0 (file offset 0x3b9a0)
 * Binary: /binaries/apache2-study/build/2.4.9/rootfs/usr/sbin/apache2
 * Ghidra version: 7.0.0 ; language x86:LE:64:default (image base 0x100000)
 *
 * Closure: the only callee is apr_palloc @ 00133fe0, a well-known APR
 * library routine reached through a PLT thunk; it is NOT an
 * application-defined function and is therefore not decompiled (used via
 * its APR header in the reconstruction). No other callees, no referenced
 * application globals/structs.
 *
 * Output below is exactly as returned by the Ghidra decompiler; it has NOT
 * been renamed, retyped, reformatted, or corrected.
 */

void ap_escape_quotes(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  int iVar3;
  char *pcVar4;
  char cVar5;
  int iVar6;
  long lVar7;

  cVar5 = *param_2;
  if (cVar5 == '\0') {
    lVar7 = 1;
  }
  else {
    pcVar2 = param_2;
    iVar3 = 0;
    do {
      iVar6 = iVar3 + 1;
      if (cVar5 == '\"') {
        iVar6 = iVar3 + 2;
        cVar5 = pcVar2[1];
      }
      else if (cVar5 == '\\') {
        if (pcVar2[1] == '\0') break;
        cVar5 = pcVar2[2];
        iVar6 = iVar3 + 2;
        pcVar2 = pcVar2 + 1;
      }
      else {
        cVar5 = pcVar2[1];
      }
      pcVar2 = pcVar2 + 1;
      iVar3 = iVar6;
    } while (cVar5 != '\0');
    lVar7 = (long)(iVar6 + 1);
  }
  pcVar2 = (char *)apr_palloc(param_1,lVar7);
  for (; cVar5 = *param_2, pcVar4 = pcVar2, cVar5 != '\0'; param_2 = param_2 + 1) {
    if (cVar5 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar2 = '\\';
        pcVar1 = param_2 + 1;
        pcVar4 = pcVar2 + 2;
        param_2 = param_2 + 2;
        pcVar2[1] = *pcVar1;
        cVar5 = *param_2;
        goto LAB_0013ba10;
      }
      cVar5 = '\\';
    }
    else {
LAB_0013ba10:
      if (cVar5 == '\"') {
        *pcVar4 = '\\';
        pcVar4 = pcVar4 + 1;
        cVar5 = *param_2;
      }
      pcVar2 = pcVar4;
      if (cVar5 == '\0') break;
    }
    *pcVar2 = cVar5;
    pcVar2 = pcVar2 + 1;
  }
  *pcVar4 = '\0';
  return;
}

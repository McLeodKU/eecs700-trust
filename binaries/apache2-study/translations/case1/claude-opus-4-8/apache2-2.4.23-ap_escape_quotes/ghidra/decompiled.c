/*
 * BugSpray Q2 (Apache, Case 1) — native Ghidra decompiler output.
 * Program: apache2 (2.4.23-8), x86:LE:64:default, gcc.
 * Target function: ap_escape_quotes @ 00138430 (file offset 0x38430, base 0x100000).
 * Output preserved exactly as returned by GhidraMCP; not cleaned or corrected.
 *
 * Closure callee: apr_palloc (EXTERNAL, imported from libapr-1). No body is
 * present in this binary, so Ghidra cannot decompile it:
 *   address: EXTERNAL:0000012d
 *   status : decompile_failed
 *   error  : "Exception while decompiling EXTERNAL:0000012d: Cannot marshal
 *             address space: EXTERNAL"
 * It is modeled in the Rust port as a well-known APR allocator (see notes).
 */

/* ===== ap_escape_quotes @ 00138430 ===== */

void ap_escape_quotes(undefined8 param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  int iVar6;
  long lVar7;

  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar7 = 1;
  }
  else {
    pcVar4 = param_2;
    iVar2 = 0;
    do {
      iVar6 = iVar2 + 1;
      if (cVar1 == '\"') {
        iVar6 = iVar2 + 2;
        cVar1 = pcVar4[1];
      }
      else if (cVar1 == '\\') {
        if (pcVar4[1] == '\0') break;
        cVar1 = pcVar4[2];
        iVar6 = iVar2 + 2;
        pcVar4 = pcVar4 + 1;
      }
      else {
        cVar1 = pcVar4[1];
      }
      pcVar4 = pcVar4 + 1;
      iVar2 = iVar6;
    } while (cVar1 != '\0');
    lVar7 = (long)(iVar6 + 1);
  }
  pcVar4 = (char *)apr_palloc(param_1,lVar7);
  cVar1 = *param_2;
  while (pcVar3 = pcVar4, cVar1 != '\0') {
    if (cVar1 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar4 = '\\';
        pcVar3 = pcVar4 + 2;
        pcVar5 = param_2 + 2;
        pcVar4[1] = param_2[1];
        cVar1 = param_2[2];
        if (cVar1 == '\"') goto LAB_0013848a;
        goto LAB_00138494;
      }
    }
    else {
      pcVar5 = param_2;
      if (cVar1 == '\"') {
LAB_0013848a:
        *pcVar3 = '\\';
        cVar1 = *pcVar5;
        pcVar3 = pcVar3 + 1;
LAB_00138494:
        pcVar4 = pcVar3;
        param_2 = pcVar5;
        if (cVar1 == '\0') break;
      }
    }
    param_2 = param_2 + 1;
    *pcVar4 = cVar1;
    pcVar4 = pcVar4 + 1;
    cVar1 = *param_2;
  }
  *pcVar3 = '\0';
  return;
}

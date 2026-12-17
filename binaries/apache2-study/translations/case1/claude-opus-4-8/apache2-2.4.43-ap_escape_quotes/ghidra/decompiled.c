/*
 * BugSpray Q2 (Apache, Case 1) - native Ghidra decompiler output.
 * Program: apache2 (Apache httpd 2.4.43, amd64, ELF64 LSB PIE)
 * Ghidra 7.0.0. Output preserved verbatim; NOT cleaned, renamed, or corrected.
 *
 * Target function:
 *   ap_escape_quotes @ 0013c740  (dynamic-symbol-table name; file offset 0x3c740)
 *
 * Closure:
 *   apr_palloc @ 00135870 (thunk -> EXTERNAL apr_palloc; APR library allocator).
 *   The EXTERNAL target cannot be marshalled by the decompiler
 *   ("Cannot marshal address space: EXTERNAL"); the thunk body is shown.
 */

/* ===== TARGET: ap_escape_quotes @ 0013c740 ===== */

void ap_escape_quotes(undefined8 param_1,char *param_2)

{
  char cVar1;
  char cVar2;
  char *pcVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  long lVar7;
  int iVar8;
  bool bVar9;

  cVar2 = *param_2;
  if (cVar2 == '\0') {
    lVar7 = 1;
  }
  else {
    pcVar3 = param_2;
    iVar4 = 0;
    do {
      cVar1 = pcVar3[1];
      iVar8 = iVar4 + 1;
      pcVar6 = pcVar3 + 1;
      if (cVar2 == '\"') {
        iVar8 = iVar4 + 2;
        cVar2 = cVar1;
      }
      else {
        bVar9 = cVar2 == '\\';
        cVar2 = cVar1;
        if (bVar9) {
          if (cVar1 == '\0') break;
          iVar8 = iVar4 + 2;
          pcVar6 = pcVar3 + 2;
          cVar2 = pcVar3[2];
        }
      }
      pcVar3 = pcVar6;
      iVar4 = iVar8;
    } while (cVar2 != '\0');
    lVar7 = (long)(iVar8 + 1);
  }
  pcVar3 = (char *)apr_palloc(param_1,lVar7);
  cVar2 = *param_2;
  do {
    if (cVar2 == '\0') {
      *pcVar3 = '\0';
      return;
    }
    if (cVar2 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar3 = '\\';
        pcVar6 = param_2 + 2;
        pcVar5 = pcVar3 + 2;
        pcVar3[1] = param_2[1];
        cVar2 = param_2[2];
        pcVar3 = pcVar5;
        param_2 = pcVar6;
        if (cVar2 == '\"') goto LAB_0013c7c5;
LAB_0013c7d2:
        if (cVar2 == '\0') {
          *pcVar3 = '\0';
          return;
        }
      }
    }
    else {
      pcVar5 = pcVar3;
      pcVar6 = param_2;
      if (cVar2 == '\"') {
LAB_0013c7c5:
        *pcVar5 = '\\';
        cVar2 = *pcVar6;
        pcVar3 = pcVar5 + 1;
        param_2 = pcVar6;
        goto LAB_0013c7d2;
      }
    }
    param_2 = param_2 + 1;
    *pcVar3 = cVar2;
    pcVar3 = pcVar3 + 1;
    cVar2 = *param_2;
  } while( true );
}


/* ===== CLOSURE: apr_palloc @ 00135870 (thunk to EXTERNAL apr_palloc) ===== */

void apr_palloc(void)

{
  apr_palloc();
  return;
}

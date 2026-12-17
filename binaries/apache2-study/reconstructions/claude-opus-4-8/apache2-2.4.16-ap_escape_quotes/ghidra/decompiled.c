/*
 * Ghidra native decompiler output (verbatim) — do not edit.
 * Program: apache2  (Apache httpd 2.4.16, Debian 2.4.16-3, amd64)
 * Ghidra version: 7.0.0
 * Image base: 0x00100000
 *
 * Target function: ap_escape_quotes @ 0x0013bef0 (dynsym offset 0x3bef0)
 * Closure callee:  apr_palloc @ 0x00134850 (PLT thunk -> imported from libapr;
 *                  external, no function body in this binary, not decompilable)
 */

/* ===== ap_escape_quotes @ 0013bef0 (TARGET) ===== */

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
  for (; cVar1 = *param_2, cVar1 != '\0'; param_2 = param_2 + 1) {
    if (cVar1 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar4 = '\\';
        pcVar3 = pcVar4 + 2;
        pcVar5 = param_2 + 2;
        pcVar4[1] = param_2[1];
        cVar1 = param_2[2];
        pcVar4 = pcVar3;
        param_2 = pcVar5;
        if (cVar1 == '\"') goto LAB_0013bf69;
        goto LAB_0013bf76;
      }
    }
    else {
      pcVar3 = pcVar4;
      pcVar5 = param_2;
      if (cVar1 == '\"') {
LAB_0013bf69:
        *pcVar3 = '\\';
        cVar1 = *pcVar5;
        pcVar4 = pcVar3 + 1;
        param_2 = pcVar5;
LAB_0013bf76:
        if (cVar1 == '\0') break;
      }
    }
    *pcVar4 = cVar1;
    pcVar4 = pcVar4 + 1;
  }
  *pcVar4 = '\0';
  return;
}

/* ===== apr_palloc @ 00134850 (CLOSURE) =====
 * is_thunk = true; resolves to an external import (libapr-1.so).
 * No decompilable body exists in this binary. Signature per APR public
 * header <apr_pools.h>:  void *apr_palloc(apr_pool_t *p, apr_size_t size);
 */

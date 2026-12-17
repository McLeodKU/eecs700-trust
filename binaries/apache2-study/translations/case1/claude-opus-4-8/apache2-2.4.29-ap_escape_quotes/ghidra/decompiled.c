/*
 * Ghidra native decompiler output (C-like), preserved verbatim.
 * Program: apache2 (Apache httpd 2.4.29, Debian 2.4.29-2, amd64)
 * Binary:  /binaries/apache2-study/build/2.4.29/rootfs/usr/sbin/apache2
 * Ghidra language: x86:LE:64:default (gcc)
 *
 * Functions in the target closure:
 *   - ap_escape_quotes  @ 0013ae90  (target)
 *   - apr_palloc        @ 00134260  (closure; PLT thunk to external APR library)
 */

/* ===== target: ap_escape_quotes @ 0013ae90 ===== */

void ap_escape_quotes(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char cVar2;
  char *pcVar3;
  int iVar4;
  char *pcVar5;
  char cVar6;
  int iVar7;
  long lVar8;
  bool bVar9;

  cVar6 = *param_2;
  if (cVar6 == '\0') {
    lVar8 = 1;
  }
  else {
    pcVar3 = param_2;
    iVar4 = 0;
    do {
      iVar7 = iVar4 + 1;
      cVar2 = pcVar3[1];
      pcVar5 = pcVar3 + 1;
      if (cVar6 == '\"') {
        iVar7 = iVar4 + 2;
        cVar6 = cVar2;
      }
      else {
        bVar9 = cVar6 == '\\';
        cVar6 = cVar2;
        if (bVar9) {
          if (cVar2 == '\0') break;
          iVar7 = iVar4 + 2;
          pcVar5 = pcVar3 + 2;
          cVar6 = pcVar3[2];
        }
      }
      pcVar3 = pcVar5;
      iVar4 = iVar7;
    } while (cVar6 != '\0');
    lVar8 = (long)(iVar7 + 1);
  }
  pcVar3 = (char *)apr_palloc(param_1,lVar8);
  cVar6 = *param_2;
  do {
    if (cVar6 == '\0') {
      *pcVar3 = '\0';
      return;
    }
    if (cVar6 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar3 = '\\';
        pcVar1 = param_2 + 2;
        pcVar5 = pcVar3 + 2;
        pcVar3[1] = param_2[1];
        cVar6 = param_2[2];
        pcVar3 = pcVar5;
        param_2 = pcVar1;
        if (cVar6 == '\"') goto LAB_0013af86;
LAB_0013af2b:
        if (cVar6 == '\0') {
          *pcVar3 = '\0';
          return;
        }
      }
    }
    else {
      pcVar5 = pcVar3;
      if (cVar6 == '\"') {
LAB_0013af86:
        *pcVar5 = '\\';
        pcVar3 = pcVar5 + 1;
        cVar6 = *param_2;
        goto LAB_0013af2b;
      }
    }
    param_2 = param_2 + 1;
    *pcVar3 = cVar6;
    pcVar3 = pcVar3 + 1;
    cVar6 = *param_2;
  } while( true );
}


/* ===== closure: apr_palloc @ 00134260 (thunk to external APR library) ===== */

void apr_palloc(void)

{
  apr_palloc();
  return;
}

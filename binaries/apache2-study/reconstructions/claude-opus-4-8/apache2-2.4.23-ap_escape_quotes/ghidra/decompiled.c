/* Ghidra native decompiler output (GhidraMCP server, Ghidra 7.0.0).
 * Program: apache2 (Apache httpd 2.4.23, amd64)
 * Preserved verbatim as returned by the decompiler. Not edited or cleaned up.
 *
 * Target function: ap_escape_quotes @ 0x00138430
 * Closure callee:  apr_palloc       @ 0x00131e20 (PLT thunk -> external apr_palloc)
 */

/* ---- target: ap_escape_quotes @ 0x00138430 ---- */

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

/* ---- closure: apr_palloc @ 0x00131e20 (thunk, classification=thunk) ---- */

void apr_palloc(void)

{
  apr_palloc();          /* tail-jump to external apr_palloc (PLT) */
  return;
}

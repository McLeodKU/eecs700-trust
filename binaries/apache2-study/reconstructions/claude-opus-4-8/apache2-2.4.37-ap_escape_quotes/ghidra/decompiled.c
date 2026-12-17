/* Ghidra native decompiler output - apache2 2.4.37 (Debian 2.4.37-1)
 * Binary: /binaries/apache2-study/build/2.4.37/rootfs/usr/sbin/apache2
 * Preserved verbatim; not cleaned up or corrected.
 *
 * TARGET: ap_escape_quotes @ 0013c5b0  (image base 0x100000, file offset 0x3c5b0)
 * CLOSURE callee: apr_palloc @ 00135850 (well-known APR API; not reconstructed,
 *   so its Ghidra body is not reproduced here - it is a thunk/import).
 */

void ap_escape_quotes(undefined8 param_1,char *param_2)

{
  char cVar1;
  char *pcVar2;
  int iVar3;
  char *pcVar4;
  char cVar5;
  char *pcVar6;
  long lVar7;
  int iVar8;
  bool bVar9;

  cVar5 = *param_2;
  if (cVar5 == '\0') {
    lVar7 = 1;
  }
  else {
    pcVar2 = param_2;
    iVar3 = 0;
    do {
      iVar8 = iVar3 + 1;
      cVar1 = pcVar2[1];
      pcVar6 = pcVar2 + 1;
      if (cVar5 == '\"') {
        iVar8 = iVar3 + 2;
        cVar5 = cVar1;
      }
      else {
        bVar9 = cVar5 == '\\';
        cVar5 = cVar1;
        if (bVar9) {
          if (cVar1 == '\0') break;
          iVar8 = iVar3 + 2;
          pcVar6 = pcVar2 + 2;
          cVar5 = pcVar2[2];
        }
      }
      pcVar2 = pcVar6;
      iVar3 = iVar8;
    } while (cVar5 != '\0');
    lVar7 = (long)(iVar8 + 1);
  }
  pcVar2 = (char *)apr_palloc(param_1,lVar7);
  cVar5 = *param_2;
  do {
    if (cVar5 == '\0') {
      *pcVar2 = '\0';
      return;
    }
    pcVar6 = param_2;
    if (cVar5 == '\\') {
      if (param_2[1] != '\0') {
        *pcVar2 = '\\';
        pcVar6 = param_2 + 2;
        pcVar4 = pcVar2 + 2;
        pcVar2[1] = param_2[1];
        cVar5 = param_2[2];
        pcVar2 = pcVar4;
        if (cVar5 == '\"') goto LAB_0013c635;
LAB_0013c63f:
        if (cVar5 == '\0') {
          *pcVar2 = '\0';
          return;
        }
      }
    }
    else {
      pcVar4 = pcVar2;
      if (cVar5 == '\"') {
LAB_0013c635:
        *pcVar4 = '\\';
        cVar5 = *pcVar6;
        pcVar2 = pcVar4 + 1;
        goto LAB_0013c63f;
      }
    }
    param_2 = pcVar6 + 1;
    *pcVar2 = cVar5;
    pcVar2 = pcVar2 + 1;
    cVar5 = *param_2;
  } while( true );
}

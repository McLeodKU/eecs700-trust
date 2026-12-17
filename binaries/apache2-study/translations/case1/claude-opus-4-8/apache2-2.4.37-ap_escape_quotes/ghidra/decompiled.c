/*
 * BugSpray Q2 (Apache, Case 1) — native GhidraMCP decompiler output.
 * Program: apache2 (Apache httpd 2.4.37-1, Debian/amd64)
 * Ghidra version: 7.0.0 (headless)
 * Image base: 0x00100000
 *
 * This file contains Ghidra's decompiler output EXACTLY as returned by the
 * MCP server. It has NOT been renamed, cleaned up, simplified, or corrected.
 *
 * Closure:
 *   - ap_escape_quotes  (TARGET)   @ 0013c5b0  -> decompiled below
 *   - apr_palloc        (callee)   EXTERNAL (imported from libapr-1.so)
 *                                  -> no body in this binary; decompilation
 *                                     reports: "Exception while decompiling
 *                                     EXTERNAL:000002df: Cannot marshal
 *                                     address space: EXTERNAL". Modeled as a
 *                                     well-known APR pool allocator in the
 *                                     Rust port (see translation_notes.md).
 */

/* ===== TARGET: ap_escape_quotes @ 0013c5b0 (size 251 bytes) ===== */
/* Ghidra-recovered signature: undefined ap_escape_quotes(void) */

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

/* ===== CALLEE: apr_palloc (EXTERNAL / imported) ===== */
/* Ghidra thunk reference: apr_palloc @ 00135850 -> EXTERNAL:000002df      */
/* Decompilation status: FAILED (external symbol, no body in this binary). */
/* undefined apr_palloc(void);  // apr_pool_t *p, apr_size_t size  (APR)   */

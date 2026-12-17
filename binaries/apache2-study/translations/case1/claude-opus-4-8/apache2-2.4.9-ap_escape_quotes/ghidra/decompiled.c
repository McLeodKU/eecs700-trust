/*
 * BugSpray Q2 (Apache, Case 1) - Native Ghidra decompiler output
 * Binary : /binaries/apache2-study/build/2.4.9/rootfs/usr/sbin/apache2
 * Ghidra : 12.1.3   (DWARF Loaded: false; names from ELF dynamic/static symtab)
 *
 * This file contains Ghidra's actual decompiler output, preserved verbatim.
 * No renaming, cleanup, or correction has been applied.
 *
 * ----------------------------------------------------------------------------
 * Target function: ap_escape_quotes @ 0x0013b9a0
 * ----------------------------------------------------------------------------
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

/*
 * ----------------------------------------------------------------------------
 * Closure callee: apr_palloc   (EXTERNAL:0000012c, PLT thunk @ 0x00133fe0)
 * ----------------------------------------------------------------------------
 * Decompilation status: FAILED (external import; no body in this binary).
 * Ghidra error: "Exception while decompiling EXTERNAL:0000012c:
 *                Cannot marshal address space: EXTERNAL"
 * apr_palloc is imported from libapr-1.so.0 (APR pool allocator). It is a
 * well-known APR API: allocates `size` bytes of uninitialized memory from the
 * given apr_pool_t and returns a pointer to it. Modeled as a stub in the Rust
 * port (see claude/translation_notes.md); no body is available to decompile.
 *
 * C-level prototype of the APR API (for reference only, not Ghidra output):
 *   void *apr_palloc(apr_pool_t *p, apr_size_t size);
 */

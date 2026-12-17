/*
 * BugSpray Q2 (Apache, Case 1) — native GhidraMCP decompiler output
 * Binary : usr/sbin/apache2  (Apache httpd 2.4.37-1, amd64, PIE, stripped)
 * Ghidra image base : 0x00100000  (file offset 0x44430 -> VA 0x00144430)
 *
 * Contents are the decompiler's native C-like output, reproduced verbatim
 * (no renaming, cleanup, or correction). Application-defined slice only.
 * External APR / httpd-core boundary functions are listed at the bottom but
 * were intentionally NOT decompiled (out of scope; modeled as stubs in Rust).
 */

/* ===================================================================== */
/* TARGET: ap_rwrite  @ 0x00144430  (exported dynsym)                    */
/* ===================================================================== */

int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if ((*(int *)(*(long *)(param_3 + 8) + 0x9c) == 0) &&
     (iVar1 = FUN_00142470(param_3,param_1,(long)param_2), iVar1 == 0)) {
    return param_2;
  }
  return -1;
}

/* ===================================================================== */
/* CLOSURE: FUN_00142470  @ 0x00142470  (file-static: buffer_output)     */
/* ===================================================================== */

ulong FUN_00142470(undefined8 *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  long *plVar7;
  long lVar8;

  uVar6 = 0;
  if (param_3 != 0) {
    lVar1 = param_1[1];
    lVar5 = FUN_001423d0();
    plVar2 = *(long **)(lVar5 + 8);
    if (param_1[0x35] == lVar5) {
      lVar8 = *plVar2;
      if (lVar8 == 0) {
        lVar8 = apr_brigade_create(*param_1,*(undefined8 *)(lVar1 + 0x80));
        *plVar2 = lVar8;
      }
      uVar6 = apr_brigade_write(lVar8,ap_filter_flush,*(undefined8 *)(lVar5 + 0x10),param_2,param_3)
      ;
      return uVar6;
    }
    plVar7 = (long *)apr_bucket_transient_create(param_2,param_3,*(undefined8 *)(lVar1 + 0x80));
    lVar1 = plVar2[1];
    uVar3 = param_1[0x35];
    *plVar7 = lVar1 + 8;
    plVar7[1] = *(long *)(lVar1 + 0x10);
    **(undefined8 **)(lVar1 + 0x10) = plVar7;
    *(long **)(lVar1 + 0x10) = plVar7;
    uVar4 = ap_pass_brigade(uVar3);
    uVar6 = (ulong)uVar4;
    apr_brigade_cleanup(plVar2[1]);
  }
  return uVar6;
}

/* ===================================================================== */
/* CLOSURE: FUN_001423d0  @ 0x001423d0  (file-static: get_old_write_filter)*/
/* ===================================================================== */

long * FUN_001423d0(undefined8 *param_1)

{
  undefined8 uVar1;
  long *plVar2;
  undefined1 (*pauVar3) [16];
  undefined8 uVar4;

  plVar2 = (long *)param_1[0x35];
  if (plVar2 != (long *)0x0) {
    if (ap_old_write_func == *plVar2) {
      return plVar2;
    }
    while( true ) {
      plVar2 = (long *)plVar2[2];
      if (plVar2 == (long *)0x0) break;
      if (*plVar2 == ap_old_write_func) {
        return plVar2;
      }
    }
  }
  pauVar3 = (undefined1 (*) [16])apr_palloc(*param_1,0x10);
  *pauVar3 = (undefined1  [16])0x0;
  uVar4 = apr_brigade_create(*param_1,*(undefined8 *)(param_1[1] + 0x80));
  uVar1 = param_1[1];
  *(undefined8 *)(*pauVar3 + 8) = uVar4;
  ap_add_output_filter("OLD_WRITE",pauVar3,param_1,uVar1);
  return (long *)param_1[0x35];
}

/* ===================================================================== */
/* BOUNDARY (external) functions — referenced by the slice, NOT          */
/* decompiled. These are APR library / httpd-core routines and well-known*/
/* globals; they are modeled as faithful stubs in the Rust port (see     */
/* claude/translation_notes.md) rather than translated.                  */
/*                                                                       */
/*   apr_brigade_create        @ 0x00135a10   (APR-util)                 */
/*   apr_brigade_write         @ 0x00135ef0   (APR-util)                 */
/*   apr_brigade_cleanup       @ 0x00135e40   (APR-util)                 */
/*   apr_bucket_transient_create @ 0x001353e0 (APR-util)                 */
/*   apr_palloc                @ 0x00135850   (APR)                      */
/*   ap_pass_brigade           @ 0x001404d0   (httpd core)               */
/*   ap_add_output_filter      @ 0x001402e0   (httpd core)               */
/*   ap_filter_flush           (global flush-callback fn ptr)            */
/*   ap_old_write_func         @ 0x001a9080   (global fn ptr)            */
/* ===================================================================== */

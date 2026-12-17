/*
 * Ghidra native decompiler output (verbatim) for apache2 2.4.23 ap_rwrite closure.
 * Binary: /binaries/apache2-study/build/2.4.23/rootfs/usr/sbin/apache2
 * Base address: 0x00100000 (PIE). Exported symbol ap_rwrite @ file offset 0x3f9e0 -> 0x0013f9e0.
 * Produced by GhidraMCP get_functions (decompiled_code). Not modified, renamed, or corrected.
 *
 * Application-defined closure:
 *   ap_rwrite     @ 0x0013f9e0  (target)
 *   FUN_0013e230  @ 0x0013e230  (closure: buffered-write helper)
 *   FUN_0013e190  @ 0x0013e190  (closure: OLD_WRITE filter locate/insert)
 *
 * Callees treated as well-known APR/httpd library APIs (NOT decompiled, modeled as
 * Rust equivalents/stubs in the port): apr_brigade_create, apr_brigade_write,
 * apr_brigade_cleanup, apr_bucket_transient_create, ap_pass_brigade, apr_palloc,
 * ap_add_output_filter. Globals referenced: ap_old_write_func, ap_filter_flush.
 */

/* ===== ap_rwrite @ 0x0013f9e0 (TARGET) ===== */

int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if (*(int *)(*(long *)(param_3 + 8) + 0x9c) == 0) {
    iVar1 = FUN_0013e230(param_3,param_1,(long)param_2);
    if (iVar1 == 0) {
      return param_2;
    }
  }
  return -1;
}


/* ===== FUN_0013e230 @ 0x0013e230 (CLOSURE) ===== */

ulong FUN_0013e230(undefined8 *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  uint uVar4;
  long lVar5;
  long *plVar6;
  ulong uVar7;
  long lVar8;

  uVar7 = 0;
  if (param_3 != 0) {
    lVar1 = param_1[1];
    lVar5 = FUN_0013e190();
    plVar2 = *(long **)(lVar5 + 8);
    if (lVar5 == param_1[0x35]) {
      lVar8 = *plVar2;
      if (lVar8 == 0) {
        lVar8 = apr_brigade_create(*param_1,*(undefined8 *)(lVar1 + 0x80));
        *plVar2 = lVar8;
      }
      uVar7 = apr_brigade_write(lVar8,ap_filter_flush,*(undefined8 *)(lVar5 + 0x10),param_2,param_3)
      ;
      return uVar7;
    }
    plVar6 = (long *)apr_bucket_transient_create(param_2,param_3,*(undefined8 *)(lVar1 + 0x80));
    lVar1 = plVar2[1];
    uVar3 = param_1[0x35];
    *plVar6 = lVar1 + 8;
    plVar6[1] = *(long *)(lVar1 + 0x10);
    **(undefined8 **)(lVar1 + 0x10) = plVar6;
    *(long **)(lVar1 + 0x10) = plVar6;
    uVar4 = ap_pass_brigade(uVar3);
    uVar7 = (ulong)uVar4;
    apr_brigade_cleanup(plVar2[1]);
  }
  return uVar7;
}


/* ===== FUN_0013e190 @ 0x0013e190 (CLOSURE) ===== */

long * FUN_0013e190(undefined8 *param_1)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  long *plVar4;

  plVar4 = (long *)param_1[0x35];
  if (plVar4 == (long *)0x0) {
LAB_0013e1be:
    puVar2 = (undefined8 *)apr_palloc(*param_1,0x10);
    *puVar2 = 0;
    puVar2[1] = 0;
    uVar3 = apr_brigade_create(*param_1,*(undefined8 *)(param_1[1] + 0x80));
    uVar1 = param_1[1];
    puVar2[1] = uVar3;
    ap_add_output_filter("OLD_WRITE",puVar2,param_1,uVar1);
    plVar4 = (long *)param_1[0x35];
  }
  else {
    if (ap_old_write_func == *plVar4) {
      return plVar4;
    }
    do {
      plVar4 = (long *)plVar4[2];
      if (plVar4 == (long *)0x0) goto LAB_0013e1be;
    } while (*plVar4 != ap_old_write_func);
  }
  return plVar4;
}

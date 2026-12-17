/*
 * GhidraMCP native decompiler output (x86:LE:64, gcc) for apache2 2.4.9.
 * Binary: /binaries/apache2-study/build/2.4.9/rootfs/usr/sbin/apache2
 * Program image base: 0x00100000
 *
 * Application-defined closure (output preserved EXACTLY as returned by Ghidra;
 * not renamed, cleaned, or corrected):
 *   - ap_rwrite        @ 0x001425d0  (target; exported symbol, offset 0x425d0)
 *   - FUN_00140f60     @ 0x00140f60  (closure; buffer_output helper)
 *   - FUN_00140ed0     @ 0x00140ed0  (closure; OLD_WRITE filter setup/lookup)
 *
 * External / library symbols referenced by the closure (resolved dynamic
 * symbols, no in-binary body to decompile; modeled as stubs/Rust equivalents
 * in the port):
 *   apr_bucket_transient_create, ap_pass_brigade, apr_brigade_cleanup,
 *   apr_brigade_create, apr_brigade_write, ap_filter_flush (fn ptr),
 *   apr_palloc, ap_add_output_filter, ap_old_write_func (global).
 */

/* ===== ap_rwrite @ 0x001425d0 (TARGET) ===== */

int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if (*(int *)(*(long *)(param_3 + 8) + 0x9c) != 0) {
    return -1;
  }
  iVar1 = FUN_00140f60(param_3,param_1,(long)param_2);
  if (iVar1 == 0) {
    return param_2;
  }
  return -1;
}


/* ===== FUN_00140f60 @ 0x00140f60 (closure: buffer_output) ===== */

ulong FUN_00140f60(undefined8 *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  uint uVar5;
  long lVar6;
  long *plVar7;
  ulong uVar8;

  lVar1 = param_1[1];
  if (param_3 == 0) {
    return 0;
  }
  lVar6 = FUN_00140ed0();
  lVar2 = param_1[0x35];
  plVar3 = *(long **)(lVar6 + 8);
  if (lVar2 != lVar6) {
    plVar7 = (long *)apr_bucket_transient_create(param_2,param_3,*(undefined8 *)(lVar1 + 0x80));
    lVar1 = plVar3[1];
    uVar4 = param_1[0x35];
    *plVar7 = lVar1 + 8;
    plVar7[1] = *(long *)(lVar1 + 0x10);
    **(undefined8 **)(lVar1 + 0x10) = plVar7;
    *(long **)(lVar1 + 0x10) = plVar7;
    uVar5 = ap_pass_brigade(uVar4);
    apr_brigade_cleanup(plVar3[1]);
    return (ulong)uVar5;
  }
  lVar6 = *plVar3;
  if (lVar6 == 0) {
    lVar6 = apr_brigade_create(*param_1,*(undefined8 *)(lVar1 + 0x80));
    *plVar3 = lVar6;
  }
  uVar8 = apr_brigade_write(lVar6,ap_filter_flush,*(undefined8 *)(lVar2 + 0x10),param_2,param_3);
  return uVar8;
}


/* ===== FUN_00140ed0 @ 0x00140ed0 (closure: OLD_WRITE filter setup/lookup) ===== */

long * FUN_00140ed0(undefined8 *param_1)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long *plVar5;

  plVar5 = (long *)param_1[0x35];
  if (plVar5 == (long *)0x0) {
LAB_00140f06:
    puVar3 = (undefined8 *)apr_palloc(*param_1,0x10);
    *puVar3 = 0;
    puVar3[1] = 0;
    uVar4 = apr_brigade_create(*param_1,*(undefined8 *)(param_1[1] + 0x80));
    uVar2 = param_1[1];
    puVar3[1] = uVar4;
    ap_add_output_filter("OLD_WRITE",puVar3,param_1,uVar2);
    plVar5 = (long *)param_1[0x35];
  }
  else {
    lVar1 = *plVar5;
    while (lVar1 != ap_old_write_func) {
      plVar5 = (long *)plVar5[2];
      if (plVar5 == (long *)0x0) goto LAB_00140f06;
      lVar1 = *plVar5;
    }
  }
  return plVar5;
}

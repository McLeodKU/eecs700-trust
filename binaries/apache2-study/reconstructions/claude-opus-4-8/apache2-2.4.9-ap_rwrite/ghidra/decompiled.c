/* Ghidra native decompiler output
 * Binary: apache2 2.4.9  (/usr/sbin/apache2, Debian 2.4.9-2, amd64)
 * Target: ap_rwrite @ 0x001425d0  plus its application-defined closure.
 *
 * Output below is preserved VERBATIM as returned by the Ghidra decompiler run
 * on the code-bearing /usr/sbin/apache2 binary (dynamic-symbol names only, so
 * internal static callees appear as FUN_<addr>). Nothing has been renamed,
 * cleaned up, or corrected.
 *
 * For reference, the Debian dbgsym (DWARF) companion resolves the FUN_ names:
 *   FUN_00140f60  ->  buffer_output
 *   FUN_00140ed0  ->  insert_old_write_filter
 * (These mappings are annotation only; the code text is unmodified.)
 */

/* ===== ap_rwrite @ 0x001425d0  (target) ===== */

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


/* ===== FUN_00140f60 @ 0x00140f60  (buffer_output) ===== */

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


/* ===== FUN_00140ed0 @ 0x00140ed0  (insert_old_write_filter) ===== */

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

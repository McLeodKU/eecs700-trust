/*
 * Native Ghidra decompiler output (verbatim) from the Apache httpd 2.4.16 binary
 * /binaries/apache2-study/build/2.4.16/rootfs/usr/sbin/apache2
 *
 * Program: apache2 (x86:LE:64:default), image base 0x100000.
 * Function names ap_rwrite / buffer_output / insert_old_write_filter and all
 * parameter types shown in the accompanying notes come from the separately
 * imported Debian dbgsym (DWARF); the code bodies below are Ghidra's actual
 * decompilation of the executable's .text (the FUN_* names are the original
 * binary program's, in which these static functions are unnamed).
 *
 * NOT edited, renamed, simplified, or corrected.
 */

/* ---- target: ap_rwrite @ 0x00143360 ---- */
undefined4 ap_rwrite(undefined8 param_1,undefined4 param_2,long param_3)

{
  int iVar1;

  if (*(int *)(*(long *)(param_3 + 8) + 0x9c) != 0) {
    return 0xffffffff;
  }
  iVar1 = FUN_001419f0(param_3,param_1);
  if (iVar1 == 0) {
    return param_2;
  }
  return 0xffffffff;
}

/* ---- closure: FUN_001419f0 (buffer_output) @ 0x001419f0 ---- */
ulong FUN_001419f0(undefined8 *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  uint uVar4;
  long lVar5;
  long *plVar6;
  ulong uVar7;
  long lVar8;

  if (param_3 == 0) {
    return 0;
  }
  lVar1 = param_1[1];
  lVar5 = FUN_00141960();
  plVar2 = *(long **)(lVar5 + 8);
  if (lVar5 != param_1[0x35]) {
    plVar6 = (long *)apr_bucket_transient_create(param_2,param_3,*(undefined8 *)(lVar1 + 0x80));
    lVar1 = plVar2[1];
    uVar3 = param_1[0x35];
    *plVar6 = lVar1 + 8;
    plVar6[1] = *(long *)(lVar1 + 0x10);
    **(undefined8 **)(lVar1 + 0x10) = plVar6;
    *(long **)(lVar1 + 0x10) = plVar6;
    uVar4 = ap_pass_brigade(uVar3);
    apr_brigade_cleanup(plVar2[1]);
    return (ulong)uVar4;
  }
  lVar8 = *plVar2;
  if (lVar8 == 0) {
    lVar8 = apr_brigade_create(*param_1,*(undefined8 *)(lVar1 + 0x80));
    *plVar2 = lVar8;
  }
  uVar7 = apr_brigade_write(lVar8,ap_filter_flush,*(undefined8 *)(lVar5 + 0x10),param_2,param_3);
  return uVar7;
}

/* ---- closure: FUN_00141960 (insert_old_write_filter) @ 0x00141960 ---- */
long * FUN_00141960(undefined8 *param_1)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long *plVar5;

  plVar5 = (long *)param_1[0x35];
  if (plVar5 == (long *)0x0) {
LAB_0014198e:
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
    while (ap_old_write_func != lVar1) {
      plVar5 = (long *)plVar5[2];
      if (plVar5 == (long *)0x0) goto LAB_0014198e;
      lVar1 = *plVar5;
    }
  }
  return plVar5;
}

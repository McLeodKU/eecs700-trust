/*
 * Ghidra native decompiler output (verbatim) for test apache2-2.4.29-ap_rwrite.
 * Binary: /binaries/apache2-study/build/2.4.29/rootfs/usr/sbin/apache2
 * Ghidra 7.0.0 (MCP). Image base 0x00100000.
 *
 * Target:  ap_rwrite @ 0x00142a80 (exported dynamic symbol; file offset 0x42a80)
 * Closure: FUN_00140d00 @ 0x00140d00 (buffer_output, direct callee of target)
 *          FUN_00140c60 @ 0x00140c60 (OLD_WRITE filter lookup/creator,
 *                                     callee of FUN_00140d00)
 *
 * Output is reproduced exactly as returned by the Ghidra decompiler; names,
 * types and formatting are NOT cleaned up. Static-helper names remain FUN_*
 * because the external Debian DWARF debug file was not loaded (see metadata.json).
 */

/* ===== target: ap_rwrite @ 0x00142a80 ===== */

int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if ((*(int *)(*(long *)(param_3 + 8) + 0x9c) == 0) &&
     (iVar1 = FUN_00140d00(param_3,param_1,(long)param_2), iVar1 == 0)) {
    return param_2;
  }
  return -1;
}


/* ===== closure: FUN_00140d00 @ 0x00140d00 (buffer_output) ===== */

ulong FUN_00140d00(undefined8 *param_1,undefined8 param_2,long param_3)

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
    lVar5 = FUN_00140c60();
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


/* ===== closure: FUN_00140c60 @ 0x00140c60 (OLD_WRITE filter lookup/creator) ===== */

long * FUN_00140c60(undefined8 *param_1)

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

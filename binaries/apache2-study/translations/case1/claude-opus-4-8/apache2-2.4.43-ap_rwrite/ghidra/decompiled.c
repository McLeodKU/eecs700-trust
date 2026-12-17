/*
 * Ghidra native decompiler output (C-like), captured verbatim via GhidraMCP.
 * Program: apache2  (Apache httpd 2.4.43, Debian 2.4.43-1, amd64)
 * Binary : /binaries/apache2-study/build/2.4.43/rootfs/usr/sbin/apache2
 * Target : ap_rwrite  @ 0x00144e00 (image base 0x100000; file offset 0x44e00)
 *
 * Application-defined closure functions included below:
 *   ap_rwrite     @ 0x00144e00  (target; exported dynamic symbol)
 *   FUN_00142c50  @ 0x00142c50  (closure; internal "buffer_output")
 *   FUN_00142bc0  @ 0x00142bc0  (closure; internal "find/create OLD_WRITE filter")
 *
 * NOT reproduced here (library / APR / httpd-core callees modeled as stubs in the
 * Rust port): apr_brigade_create, apr_brigade_write, apr_bucket_transient_create,
 * ap_pass_brigade, apr_brigade_cleanup, apr_palloc, ap_add_output_filter,
 * ap_filter_flush (referenced as a callback data pointer), ap_old_write_func (global).
 *
 * The text below is exactly what the Ghidra decompiler returned; names, types,
 * and formatting are unmodified.
 */

/* ---- ap_rwrite @ 0x00144e00 (target) ---- */

int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if ((*(int *)(*(long *)(param_3 + 8) + 0x9c) == 0) &&
     (iVar1 = FUN_00142c50(param_3,param_1,(long)param_2), iVar1 == 0)) {
    return param_2;
  }
  return -1;
}


/* ---- FUN_00142c50 @ 0x00142c50 (closure: buffer_output) ---- */

ulong FUN_00142c50(undefined8 *param_1,undefined8 param_2,long param_3)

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
    lVar5 = FUN_00142bc0();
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


/* ---- FUN_00142bc0 @ 0x00142bc0 (closure: find/create OLD_WRITE filter) ---- */

long * FUN_00142bc0(undefined8 *param_1)

{
  long *plVar1;
  undefined8 uVar2;
  undefined1 (*pauVar3) [16];
  undefined8 uVar4;

  plVar1 = (long *)param_1[0x35];
  while( true ) {
    if (plVar1 == (long *)0x0) {
      pauVar3 = (undefined1 (*) [16])apr_palloc(*param_1,0x10);
      *pauVar3 = (undefined1  [16])0x0;
      uVar4 = apr_brigade_create(*param_1,*(undefined8 *)(param_1[1] + 0x80));
      uVar2 = param_1[1];
      *(undefined8 *)(*pauVar3 + 8) = uVar4;
      ap_add_output_filter("OLD_WRITE",pauVar3,param_1,uVar2);
      return (long *)param_1[0x35];
    }
    if (*plVar1 == ap_old_write_func) break;
    plVar1 = (long *)plVar1[2];
  }
  return plVar1;
}

/*
 * BugSpray Q2 (Apache, Case 1) - GhidraMCP native decompiler output
 * Test identifier: apache2-2.4.29-ap_rwrite
 * Binary: usr/sbin/apache2 (Debian 2.4.29-2, amd64), base 0x00100000
 * Ghidra version: 7.0.0
 *
 * Contents below are Ghidra's decompiler output EXACTLY as returned by the
 * MCP server (not cleaned up, renamed, or corrected). Static helper functions
 * remain named FUN_<addr> because the Debian dbgsym DWARF was not applied
 * (see translation_notes.md / metadata.json). Functions resolved to the
 * EXTERNAL address space (APR/libaprutil imports) have no body in this binary
 * and cannot be decompiled; they are recorded here with their failure status.
 */

/* ======================================================================
 * TARGET: ap_rwrite @ 0x00142a80   (exported dynamic symbol)
 * ==================================================================== */
int ap_rwrite(undefined8 param_1,int param_2,long param_3)

{
  int iVar1;

  if ((*(int *)(*(long *)(param_3 + 8) + 0x9c) == 0) &&
     (iVar1 = FUN_00140d00(param_3,param_1,(long)param_2), iVar1 == 0)) {
    return param_2;
  }
  return -1;
}


/* ======================================================================
 * CLOSURE: FUN_00140d00 @ 0x00140d00   (static: buffer_output)
 * ==================================================================== */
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


/* ======================================================================
 * CLOSURE: FUN_00140c60 @ 0x00140c60   (static: get the OLD_WRITE filter)
 * ==================================================================== */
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


/* ======================================================================
 * CLOSURE: ap_pass_brigade @ 0x0013ee70   (in-binary, modeled as stub)
 * ==================================================================== */
undefined8 ap_pass_brigade(long *param_1,long param_2)

{
  long lVar1;
  undefined8 uVar2;

  if (param_1 != (long *)0x0) {
    if ((*(long *)(param_2 + 0x10) != 0) &&
       (*(undefined1 **)(*(long *)(param_2 + 0x10) + 0x10) == apr_bucket_type_eos)) {
      for (lVar1 = param_1[3]; lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x20)) {
        *(undefined4 *)(lVar1 + 0x17c) = 1;
      }
    }
                    // WARNING: Could not recover jumptable at 0x0013ee8e. Too many branches
                    // WARNING: Treating indirect jump as call
    uVar2 = (**(code **)(*param_1 + 8))();
    return uVar2;
  }
  return 0xffffff9c;
}


/* ======================================================================
 * CLOSURE: ap_add_output_filter @ 0x0013ec60   (in-binary thunk, modeled as stub)
 * ==================================================================== */
void ap_add_output_filter(void)

{
  FUN_0013e6e0();
  return;
}


/* ======================================================================
 * EXTERNAL closure members (APR / libaprutil imports): no body in this
 * binary. Decompilation failed with "Cannot marshal address space: EXTERNAL".
 * These are well-known library routines and are modeled in Rust, not translated.
 *
 *   apr_brigade_create          EXTERNAL:00000184  decompile_failed
 *   apr_brigade_write           EXTERNAL:0000026a  decompile_failed
 *   apr_bucket_transient_create EXTERNAL:00000088  decompile_failed
 *   apr_brigade_cleanup         EXTERNAL:00000251  decompile_failed
 *   apr_palloc                  EXTERNAL:00000143  decompile_failed
 * ==================================================================== */

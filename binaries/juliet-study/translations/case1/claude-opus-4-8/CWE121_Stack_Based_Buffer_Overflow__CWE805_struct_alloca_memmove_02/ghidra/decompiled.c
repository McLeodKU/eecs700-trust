/*
 * Ghidra native decompiler output.
 * Binary: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
 * Target: x86:LE:64:default (gcc), stripped (symbols are Ghidra FUN_/DAT_ defaults).
 *
 * Application-defined functions only (41 total). C-runtime / PLT scaffolding
 * (_DT_INIT, entry/_start, deregister_tm_clones, register_tm_clones,
 * __do_global_dtors_aux, frame_dummy, _DT_FINI, PLT thunks) is excluded.
 *
 * Output is reproduced exactly as returned by the Ghidra MCP decompiler:
 * functions are not renamed, cleaned up, or corrected.
 *
 * Referenced data constants:
 *   DAT_0010206c = "%02x"       (narrow format string, used by FUN_001015d1)
 *   DAT_00102074 = L"%02x"      (wide   format string, used by FUN_001016b1)
 */

/* === FUN_001011d9  (addr 001011d9) === */

void FUN_001011d9(void)

{
  undefined1 auStack_810 [816];
  undefined1 auStack_4e0 [408];
  undefined4 local_348 [200];
  undefined1 *local_28;
  undefined1 *local_20;
  undefined1 *local_18;
  ulong local_10;

  local_18 = auStack_4e0;
  local_20 = auStack_810;
  local_28 = local_18;
  for (local_10 = 0; local_10 < 100; local_10 = local_10 + 1) {
    local_348[local_10 * 2] = 0;
    local_348[local_10 * 2 + 1] = 0;
  }
  memmove(local_28,local_348,800);
  FUN_0010153d(local_28);
  return;
}

/* === FUN_001012b6  (addr 001012b6) === */

undefined8 FUN_001012b6(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101305("Calling bad()...");
  FUN_001011d9();
  FUN_00101305("Finished bad()");
  return 0;
}

/* === FUN_00101305  (addr 00101305) === */

void FUN_00101305(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* === FUN_00101327  (addr 00101327) === */

void FUN_00101327(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* === FUN_00101358  (addr 00101358) === */

void FUN_00101358(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* === FUN_0010137f  (addr 0010137f) === */

void FUN_0010137f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* === FUN_001013aa  (addr 001013aa) === */

void FUN_001013aa(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* === FUN_001013e1  (addr 001013e1) === */

void FUN_001013e1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === FUN_0010140b  (addr 0010140b) === */

void FUN_0010140b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === FUN_00101435  (addr 00101435) === */

void FUN_00101435(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* === FUN_0010145f  (addr 0010145f) === */

void FUN_0010145f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* === FUN_00101489  (addr 00101489) === */

void FUN_00101489(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* === FUN_001014bf  (addr 001014bf) === */

void FUN_001014bf(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* === FUN_001014e6  (addr 001014e6) === */

void FUN_001014e6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* === FUN_00101510  (addr 00101510) === */

void FUN_00101510(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* === FUN_0010153d  (addr 0010153d) === */

void FUN_0010153d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* === FUN_0010156f  (addr 0010156f) === */

void FUN_0010156f(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* === FUN_001015d1  (addr 001015d1) === */

ulong FUN_001015d1(long param_1,ulong param_2,long param_3)

{
  ushort **ppuVar1;
  undefined1 local_14 [4];
  ulong local_10;

  local_10 = 0;
  while( true ) {
    if (param_2 <= local_10) {
      return local_10;
    }
    ppuVar1 = __ctype_b_loc();
    if (((*ppuVar1)[*(char *)(param_3 + local_10 * 2)] & 0x1000) == 0) break;
    ppuVar1 = __ctype_b_loc();
    if (((*ppuVar1)[*(char *)(param_3 + local_10 * 2 + 1)] & 0x1000) == 0) {
      return local_10;
    }
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_0010206c,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* === FUN_001016b1  (addr 001016b1) === */

ulong FUN_001016b1(long param_1,ulong param_2,long param_3)

{
  int iVar1;
  undefined1 local_14 [4];
  ulong local_10;

  local_10 = 0;
  while( true ) {
    if (param_2 <= local_10) {
      return local_10;
    }
    iVar1 = iswxdigit(*(wint_t *)(param_3 + local_10 * 8));
    if (iVar1 == 0) break;
    iVar1 = iswxdigit(*(wint_t *)(param_3 + local_10 * 8 + 4));
    if (iVar1 == 0) {
      return local_10;
    }
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102074,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* === FUN_0010176c  (addr 0010176c) === */

undefined8 FUN_0010176c(void)

{
  return 1;
}

/* === FUN_00101777  (addr 00101777) === */

undefined8 FUN_00101777(void)

{
  return 0;
}

/* === FUN_00101782  (addr 00101782) === */

int FUN_00101782(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* === FUN_001017a0  (addr 001017a0) === */

void FUN_001017a0(void)

{
  return;
}

/* === FUN_001017a7  (addr 001017a7) === */

void FUN_001017a7(void)

{
  return;
}

/* === FUN_001017ae  (addr 001017ae) === */

void FUN_001017ae(void)

{
  return;
}

/* === FUN_001017b5  (addr 001017b5) === */

void FUN_001017b5(void)

{
  return;
}

/* === FUN_001017bc  (addr 001017bc) === */

void FUN_001017bc(void)

{
  return;
}

/* === FUN_001017c3  (addr 001017c3) === */

void FUN_001017c3(void)

{
  return;
}

/* === FUN_001017ca  (addr 001017ca) === */

void FUN_001017ca(void)

{
  return;
}

/* === FUN_001017d1  (addr 001017d1) === */

void FUN_001017d1(void)

{
  return;
}

/* === FUN_001017d8  (addr 001017d8) === */

void FUN_001017d8(void)

{
  return;
}

/* === FUN_001017df  (addr 001017df) === */

void FUN_001017df(void)

{
  return;
}

/* === FUN_001017e6  (addr 001017e6) === */

void FUN_001017e6(void)

{
  return;
}

/* === FUN_001017ed  (addr 001017ed) === */

void FUN_001017ed(void)

{
  return;
}

/* === FUN_001017f4  (addr 001017f4) === */

void FUN_001017f4(void)

{
  return;
}

/* === FUN_001017fb  (addr 001017fb) === */

void FUN_001017fb(void)

{
  return;
}

/* === FUN_00101802  (addr 00101802) === */

void FUN_00101802(void)

{
  return;
}

/* === FUN_00101809  (addr 00101809) === */

void FUN_00101809(void)

{
  return;
}

/* === FUN_00101810  (addr 00101810) === */

void FUN_00101810(void)

{
  return;
}

/* === FUN_00101817  (addr 00101817) === */

void FUN_00101817(void)

{
  return;
}

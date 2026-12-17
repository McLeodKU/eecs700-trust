/*
 * Ghidra native decompiler output
 * Binary: CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08
 * Architecture: x86:LE:64 (ELF 64-bit PIE, stripped)
 *
 * Contents: all 42 application-defined functions (FUN_00101209 .. FUN_00101802).
 * Output preserved exactly as returned by the Ghidra MCP decompiler.
 * Function/variable names were NOT renamed, cleaned up, or corrected.
 *
 * CRT/runtime glue (_DT_INIT, FUN_00101020, entry, FUN_00101150, FUN_00101180,
 * _INIT_0, _FINI_0, _DT_FINI) and PLT thunks are not reproduced here; they are
 * recorded in function_inventory.csv. The ELF entry stub is shown for reference.
 */

/* ----- reference: ELF entry stub (_start), classified CRT ----- */
void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_001012a1,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}

/* ================= application-defined functions ================= */

undefined8 FUN_00101209(void)

{
  return 1;
}


undefined8 FUN_00101214(void)

{
  return 0;
}


void FUN_0010121f(void)

{
  int iVar1;
  undefined1 local_38 [16];
  undefined1 local_28 [16];
  undefined8 local_18;
  undefined4 *local_10;

  local_10 = (undefined4 *)0x0;
  iVar1 = FUN_00101209();
  if (iVar1 != 0) {
    local_10 = malloc(10);
    if (local_10 == (undefined4 *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
  }
  local_38 = (undefined1  [16])0x0;
  local_28 = (undefined1  [16])0x0;
  local_18 = 0;
  memmove(local_10,local_38,0x28);
  FUN_00101343(*local_10);
  free(local_10);
  return;
}


undefined8 FUN_001012a1(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012f0("Calling bad()...");
  FUN_0010121f();
  FUN_001012f0("Finished bad()");
  return 0;
}


void FUN_001012f0(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


void FUN_00101312(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


void FUN_00101343(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


void FUN_0010136a(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101395(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


void FUN_001013cc(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013f6(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_00101420(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


void FUN_0010144a(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101474(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


void FUN_001014aa(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


void FUN_001014d1(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


void FUN_001014fb(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


void FUN_00101528(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


void FUN_0010155a(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


ulong FUN_001015bc(long param_1,ulong param_2,long param_3)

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


ulong FUN_0010169c(long param_1,ulong param_2,long param_3)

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


undefined8 FUN_00101757(void)

{
  return 1;
}


undefined8 FUN_00101762(void)

{
  return 0;
}


int FUN_0010176d(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


void FUN_0010178b(void)

{
  return;
}


void FUN_00101792(void)

{
  return;
}


void FUN_00101799(void)

{
  return;
}


void FUN_001017a0(void)

{
  return;
}


void FUN_001017a7(void)

{
  return;
}


void FUN_001017ae(void)

{
  return;
}


void FUN_001017b5(void)

{
  return;
}


void FUN_001017bc(void)

{
  return;
}


void FUN_001017c3(void)

{
  return;
}


void FUN_001017ca(void)

{
  return;
}


void FUN_001017d1(void)

{
  return;
}


void FUN_001017d8(void)

{
  return;
}


void FUN_001017df(void)

{
  return;
}


void FUN_001017e6(void)

{
  return;
}


void FUN_001017ed(void)

{
  return;
}


void FUN_001017f4(void)

{
  return;
}


void FUN_001017fb(void)

{
  return;
}


void FUN_00101802(void)

{
  return;
}

/*
 * Ghidra native decompiler output
 * Program: CWE124_Buffer_Underwrite__CWE839_negative_08
 * Architecture: x86:LE:64:default (gcc), little-endian, PIE, stripped
 * Ghidra version: 7.0.0
 *
 * All 49 application-defined (non-thunk) functions are included below in
 * address order. Output is preserved exactly as returned by the Ghidra MCP
 * decompiler (names/variables not renamed or cleaned up).
 *
 * Referenced data:
 *   DAT_00102090 = "%02x"   (narrow, used by sscanf  in FUN_00101587)
 *   DAT_00102098 = L"%02x"  (wide,   used by swscanf in FUN_00101667)
 */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_0010126c,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


// WARNING: Removing unreachable block (ram,0x00101123)
// WARNING: Removing unreachable block (ram,0x0010112f)

void FUN_00101110(void)

{
  return;
}


// WARNING: Removing unreachable block (ram,0x00101164)
// WARNING: Removing unreachable block (ram,0x00101170)

void FUN_00101140(void)

{
  return;
}


void _FINI_0(void)

{
  if (DAT_00104068 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104058);
  FUN_00101110();
  DAT_00104068 = 1;
  return;
}


undefined8 FUN_001011c9(void)

{
  return 1;
}


undefined8 FUN_001011d4(void)

{
  return 0;
}


void FUN_001011df(void)

{
  int iVar1;
  undefined1 local_38 [16];
  undefined1 local_28 [16];
  undefined8 local_18;
  int local_10;
  int local_c;

  local_c = -1;
  iVar1 = FUN_001011c9();
  if (iVar1 != 0) {
    local_c = -5;
  }
  iVar1 = FUN_001011c9();
  if (iVar1 != 0) {
    local_38 = (undefined1  [16])0x0;
    local_28 = (undefined1  [16])0x0;
    local_18 = 0;
    if (local_c < 10) {
      *(undefined4 *)(local_38 + (long)local_c * 4) = 1;
      for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
        FUN_0010130e(*(undefined4 *)(local_38 + (long)local_10 * 4));
      }
    }
    else {
      FUN_001012bb("ERROR: Array index is negative.");
    }
  }
  return;
}


undefined8 FUN_0010126c(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012bb("Calling bad()...");
  FUN_001011df();
  FUN_001012bb("Finished bad()");
  return 0;
}


void FUN_001012bb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


void FUN_001012dd(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


void FUN_0010130e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


void FUN_00101335(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101360(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


void FUN_00101397(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013c1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013eb(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


void FUN_00101415(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_0010143f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


void FUN_00101475(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


void FUN_0010149c(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


void FUN_001014c6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


void FUN_001014f3(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


void FUN_00101525(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


ulong FUN_00101587(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102090,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


ulong FUN_00101667(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102098,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


undefined8 FUN_00101722(void)

{
  return 1;
}


undefined8 FUN_0010172d(void)

{
  return 0;
}


int FUN_00101738(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


void FUN_00101756(void)

{
  return;
}


void FUN_0010175d(void)

{
  return;
}


void FUN_00101764(void)

{
  return;
}


void FUN_0010176b(void)

{
  return;
}


void FUN_00101772(void)

{
  return;
}


void FUN_00101779(void)

{
  return;
}


void FUN_00101780(void)

{
  return;
}


void FUN_00101787(void)

{
  return;
}


void FUN_0010178e(void)

{
  return;
}


void FUN_00101795(void)

{
  return;
}


void FUN_0010179c(void)

{
  return;
}


void FUN_001017a3(void)

{
  return;
}


void FUN_001017aa(void)

{
  return;
}


void FUN_001017b1(void)

{
  return;
}


void FUN_001017b8(void)

{
  return;
}


void FUN_001017bf(void)

{
  return;
}


void FUN_001017c6(void)

{
  return;
}


void FUN_001017cd(void)

{
  return;
}


void _DT_FINI(void)

{
  return;
}

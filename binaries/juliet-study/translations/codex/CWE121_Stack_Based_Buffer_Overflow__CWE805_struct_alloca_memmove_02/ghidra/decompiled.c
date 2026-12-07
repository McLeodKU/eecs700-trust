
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
  
  __libc_start_main(FUN_001012b6,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



// WARNING: Removing unreachable block (ram,0x00101133)
// WARNING: Removing unreachable block (ram,0x0010113f)

void FUN_00101120(void)

{
  return;
}



// WARNING: Removing unreachable block (ram,0x00101174)
// WARNING: Removing unreachable block (ram,0x00101180)

void FUN_00101150(void)

{
  return;
}



void _FINI_0(void)

{
  if (DAT_00104070 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104060);
  FUN_00101120();
  DAT_00104070 = 1;
  return;
}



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



void FUN_00101305(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



void FUN_00101327(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



void FUN_00101358(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



void FUN_0010137f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_001013aa(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



void FUN_001013e1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_0010140b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_00101435(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



void FUN_0010145f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_00101489(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



void FUN_001014bf(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



void FUN_001014e6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



void FUN_00101510(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



void FUN_0010153d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



void FUN_0010156f(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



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



undefined8 FUN_0010176c(void)

{
  return 1;
}



undefined8 FUN_00101777(void)

{
  return 0;
}



int FUN_00101782(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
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



void FUN_00101809(void)

{
  return;
}



void FUN_00101810(void)

{
  return;
}



void FUN_00101817(void)

{
  return;
}



void _DT_FINI(void)

{
  return;
}



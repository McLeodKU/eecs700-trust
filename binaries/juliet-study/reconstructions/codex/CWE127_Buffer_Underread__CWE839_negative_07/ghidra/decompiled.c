/* _DT_INIT @ 00101000 */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}



/* FUN_00101020 @ 00101020 */

void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}



/* entry @ 001010e0 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_00101230,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



/* FUN_00101110 @ 00101110 */

// WARNING: Removing unreachable block (ram,0x00101123)
// WARNING: Removing unreachable block (ram,0x0010112f)

void FUN_00101110(void)

{
  return;
}



/* FUN_00101140 @ 00101140 */

// WARNING: Removing unreachable block (ram,0x00101164)
// WARNING: Removing unreachable block (ram,0x00101170)

void FUN_00101140(void)

{
  return;
}



/* _FINI_0 @ 00101180 */

void _FINI_0(void)

{
  if (DAT_00104070 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104058);
  FUN_00101110();
  DAT_00104070 = 1;
  return;
}



/* FUN_001011c9 @ 001011c9 */

// WARNING: Removing unreachable block (ram,0x0010121e)

void FUN_001011c9(void)

{
  undefined4 uStack_4c;
  
  if (DAT_00104060 == 5) {
    FUN_001012d2(uStack_4c);
  }
  return;
}



/* FUN_00101230 @ 00101230 */

undefined8 FUN_00101230(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010127f("Calling bad()...");
  FUN_001011c9();
  FUN_0010127f("Finished bad()");
  return 0;
}



/* FUN_0010127f @ 0010127f */

void FUN_0010127f(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_001012a1 @ 001012a1 */

void FUN_001012a1(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_001012d2 @ 001012d2 */

void FUN_001012d2(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_001012f9 @ 001012f9 */

void FUN_001012f9(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101324 @ 00101324 */

void FUN_00101324(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_0010135b @ 0010135b */

void FUN_0010135b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_00101385 @ 00101385 */

void FUN_00101385(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013af @ 001013af */

void FUN_001013af(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_001013d9 @ 001013d9 */

void FUN_001013d9(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101403 @ 00101403 */

void FUN_00101403(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_00101439 @ 00101439 */

void FUN_00101439(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_00101460 @ 00101460 */

void FUN_00101460(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_0010148a @ 0010148a */

void FUN_0010148a(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_001014b7 @ 001014b7 */

void FUN_001014b7(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_001014e9 @ 001014e9 */

void FUN_001014e9(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_0010154b @ 0010154b */

ulong FUN_0010154b(long param_1,ulong param_2,long param_3)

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



/* FUN_0010162b @ 0010162b */

ulong FUN_0010162b(long param_1,ulong param_2,long param_3)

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



/* FUN_001016e6 @ 001016e6 */

undefined8 FUN_001016e6(void)

{
  return 1;
}



/* FUN_001016f1 @ 001016f1 */

undefined8 FUN_001016f1(void)

{
  return 0;
}



/* FUN_001016fc @ 001016fc */

int FUN_001016fc(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_0010171a @ 0010171a */

void FUN_0010171a(void)

{
  return;
}



/* FUN_00101721 @ 00101721 */

void FUN_00101721(void)

{
  return;
}



/* FUN_00101728 @ 00101728 */

void FUN_00101728(void)

{
  return;
}



/* FUN_0010172f @ 0010172f */

void FUN_0010172f(void)

{
  return;
}



/* FUN_00101736 @ 00101736 */

void FUN_00101736(void)

{
  return;
}



/* FUN_0010173d @ 0010173d */

void FUN_0010173d(void)

{
  return;
}



/* FUN_00101744 @ 00101744 */

void FUN_00101744(void)

{
  return;
}



/* FUN_0010174b @ 0010174b */

void FUN_0010174b(void)

{
  return;
}



/* FUN_00101752 @ 00101752 */

void FUN_00101752(void)

{
  return;
}



/* FUN_00101759 @ 00101759 */

void FUN_00101759(void)

{
  return;
}



/* FUN_00101760 @ 00101760 */

void FUN_00101760(void)

{
  return;
}



/* FUN_00101767 @ 00101767 */

void FUN_00101767(void)

{
  return;
}



/* FUN_0010176e @ 0010176e */

void FUN_0010176e(void)

{
  return;
}



/* FUN_00101775 @ 00101775 */

void FUN_00101775(void)

{
  return;
}



/* FUN_0010177c @ 0010177c */

void FUN_0010177c(void)

{
  return;
}



/* FUN_00101783 @ 00101783 */

void FUN_00101783(void)

{
  return;
}



/* FUN_0010178a @ 0010178a */

void FUN_0010178a(void)

{
  return;
}



/* FUN_00101791 @ 00101791 */

void FUN_00101791(void)

{
  return;
}



/* _DT_FINI @ 00101798 */

void _DT_FINI(void)

{
  return;
}




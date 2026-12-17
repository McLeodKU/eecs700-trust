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
  
  __libc_start_main(FUN_0010126c,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  if (DAT_00104068 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104058);
  FUN_00101110();
  DAT_00104068 = 1;
  return;
}



/* FUN_001011c9 @ 001011c9 */

undefined8 FUN_001011c9(void)

{
  return 1;
}



/* FUN_001011d4 @ 001011d4 */

undefined8 FUN_001011d4(void)

{
  return 0;
}



/* FUN_001011df @ 001011df */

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



/* FUN_0010126c @ 0010126c */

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



/* FUN_001012bb @ 001012bb */

void FUN_001012bb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_001012dd @ 001012dd */

void FUN_001012dd(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_0010130e @ 0010130e */

void FUN_0010130e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_00101335 @ 00101335 */

void FUN_00101335(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101360 @ 00101360 */

void FUN_00101360(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_00101397 @ 00101397 */

void FUN_00101397(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013c1 @ 001013c1 */

void FUN_001013c1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013eb @ 001013eb */

void FUN_001013eb(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_00101415 @ 00101415 */

void FUN_00101415(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_0010143f @ 0010143f */

void FUN_0010143f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_00101475 @ 00101475 */

void FUN_00101475(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_0010149c @ 0010149c */

void FUN_0010149c(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014c6 @ 001014c6 */

void FUN_001014c6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_001014f3 @ 001014f3 */

void FUN_001014f3(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_00101525 @ 00101525 */

void FUN_00101525(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_00101587 @ 00101587 */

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



/* FUN_00101667 @ 00101667 */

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



/* FUN_00101722 @ 00101722 */

undefined8 FUN_00101722(void)

{
  return 1;
}



/* FUN_0010172d @ 0010172d */

undefined8 FUN_0010172d(void)

{
  return 0;
}



/* FUN_00101738 @ 00101738 */

int FUN_00101738(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_00101756 @ 00101756 */

void FUN_00101756(void)

{
  return;
}



/* FUN_0010175d @ 0010175d */

void FUN_0010175d(void)

{
  return;
}



/* FUN_00101764 @ 00101764 */

void FUN_00101764(void)

{
  return;
}



/* FUN_0010176b @ 0010176b */

void FUN_0010176b(void)

{
  return;
}



/* FUN_00101772 @ 00101772 */

void FUN_00101772(void)

{
  return;
}



/* FUN_00101779 @ 00101779 */

void FUN_00101779(void)

{
  return;
}



/* FUN_00101780 @ 00101780 */

void FUN_00101780(void)

{
  return;
}



/* FUN_00101787 @ 00101787 */

void FUN_00101787(void)

{
  return;
}



/* FUN_0010178e @ 0010178e */

void FUN_0010178e(void)

{
  return;
}



/* FUN_00101795 @ 00101795 */

void FUN_00101795(void)

{
  return;
}



/* FUN_0010179c @ 0010179c */

void FUN_0010179c(void)

{
  return;
}



/* FUN_001017a3 @ 001017a3 */

void FUN_001017a3(void)

{
  return;
}



/* FUN_001017aa @ 001017aa */

void FUN_001017aa(void)

{
  return;
}



/* FUN_001017b1 @ 001017b1 */

void FUN_001017b1(void)

{
  return;
}



/* FUN_001017b8 @ 001017b8 */

void FUN_001017b8(void)

{
  return;
}



/* FUN_001017bf @ 001017bf */

void FUN_001017bf(void)

{
  return;
}



/* FUN_001017c6 @ 001017c6 */

void FUN_001017c6(void)

{
  return;
}



/* FUN_001017cd @ 001017cd */

void FUN_001017cd(void)

{
  return;
}



/* _DT_FINI @ 001017d4 */

void _DT_FINI(void)

{
  return;
}




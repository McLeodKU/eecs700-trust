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



/* entry @ 00101110 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_00101253,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



/* FUN_00101140 @ 00101140 */

// WARNING: Removing unreachable block (ram,0x00101153)
// WARNING: Removing unreachable block (ram,0x0010115f)

void FUN_00101140(void)

{
  return;
}



/* FUN_00101170 @ 00101170 */

// WARNING: Removing unreachable block (ram,0x00101194)
// WARNING: Removing unreachable block (ram,0x001011a0)

void FUN_00101170(void)

{
  return;
}



/* _FINI_0 @ 001011b0 */

void _FINI_0(void)

{
  if (DAT_00104080 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104070);
  FUN_00101140();
  DAT_00104080 = 1;
  return;
}



/* FUN_001011f9 @ 001011f9 */

void FUN_001011f9(void)

{
  void *__ptr;
  
  __ptr = malloc(100);
  if (__ptr == (void *)0x0) {
                    // WARNING: Subroutine does not return
    exit(-1);
  }
  free(__ptr);
  free(__ptr);
  return;
}



/* FUN_00101253 @ 00101253 */

undefined8 FUN_00101253(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012a2("Calling bad()...");
  FUN_001011f9();
  FUN_001012a2("Finished bad()");
  return 0;
}



/* FUN_001012a2 @ 001012a2 */

void FUN_001012a2(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_001012c4 @ 001012c4 */

void FUN_001012c4(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_001012f5 @ 001012f5 */

void FUN_001012f5(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_0010131c @ 0010131c */

void FUN_0010131c(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101347 @ 00101347 */

void FUN_00101347(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_0010137e @ 0010137e */

void FUN_0010137e(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013a8 @ 001013a8 */

void FUN_001013a8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013d2 @ 001013d2 */

void FUN_001013d2(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_001013fc @ 001013fc */

void FUN_001013fc(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101426 @ 00101426 */

void FUN_00101426(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_0010145c @ 0010145c */

void FUN_0010145c(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_00101483 @ 00101483 */

void FUN_00101483(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014ad @ 001014ad */

void FUN_001014ad(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_001014da @ 001014da */

void FUN_001014da(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_0010150c @ 0010150c */

void FUN_0010150c(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_0010156e @ 0010156e */

ulong FUN_0010156e(long param_1,ulong param_2,long param_3)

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



/* FUN_0010164e @ 0010164e */

ulong FUN_0010164e(long param_1,ulong param_2,long param_3)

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



/* FUN_00101709 @ 00101709 */

undefined8 FUN_00101709(void)

{
  return 1;
}



/* FUN_00101714 @ 00101714 */

undefined8 FUN_00101714(void)

{
  return 0;
}



/* FUN_0010171f @ 0010171f */

int FUN_0010171f(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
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



/* FUN_00101798 @ 00101798 */

void FUN_00101798(void)

{
  return;
}



/* FUN_0010179f @ 0010179f */

void FUN_0010179f(void)

{
  return;
}



/* FUN_001017a6 @ 001017a6 */

void FUN_001017a6(void)

{
  return;
}



/* FUN_001017ad @ 001017ad */

void FUN_001017ad(void)

{
  return;
}



/* FUN_001017b4 @ 001017b4 */

void FUN_001017b4(void)

{
  return;
}



/* _DT_FINI @ 001017bc */

void _DT_FINI(void)

{
  return;
}




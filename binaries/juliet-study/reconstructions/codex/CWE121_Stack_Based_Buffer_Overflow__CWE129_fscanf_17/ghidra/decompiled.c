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



/* entry @ 001010f0 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_0010128d,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



/* FUN_00101120 @ 00101120 */

// WARNING: Removing unreachable block (ram,0x00101133)
// WARNING: Removing unreachable block (ram,0x0010113f)

void FUN_00101120(void)

{
  return;
}



/* FUN_00101150 @ 00101150 */

// WARNING: Removing unreachable block (ram,0x00101174)
// WARNING: Removing unreachable block (ram,0x00101180)

void FUN_00101150(void)

{
  return;
}



/* _FINI_0 @ 00101190 */

void _FINI_0(void)

{
  if (DAT_00104078 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104060);
  FUN_00101120();
  DAT_00104078 = 1;
  return;
}



/* FUN_001011d9 @ 001011d9 */

void FUN_001011d9(void)

{
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  int local_18;
  int local_14;
  int local_10;
  int local_c;
  
  local_18 = -1;
  for (local_c = 0; local_c < 1; local_c = local_c + 1) {
    __isoc99_fscanf(stdin,&DAT_00102008,&local_18);
  }
  for (local_10 = 0; local_10 < 1; local_10 = local_10 + 1) {
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    if (local_18 < 0) {
      FUN_001012dc("ERROR: Array index is negative.");
    }
    else {
      *(undefined4 *)(local_48 + (long)local_18 * 4) = 1;
      for (local_14 = 0; local_14 < 10; local_14 = local_14 + 1) {
        FUN_0010132f(*(undefined4 *)(local_48 + (long)local_14 * 4));
      }
    }
  }
  return;
}



/* FUN_0010128d @ 0010128d */

undefined8 FUN_0010128d(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012dc("Calling bad()...");
  FUN_001011d9();
  FUN_001012dc("Finished bad()");
  return 0;
}



/* FUN_001012dc @ 001012dc */

void FUN_001012dc(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_001012fe @ 001012fe */

void FUN_001012fe(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_0010132f @ 0010132f */

void FUN_0010132f(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_00101356 @ 00101356 */

void FUN_00101356(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101381 @ 00101381 */

void FUN_00101381(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_001013b8 @ 001013b8 */

void FUN_001013b8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013e2 @ 001013e2 */

void FUN_001013e2(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_0010140c @ 0010140c */

void FUN_0010140c(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_00101436 @ 00101436 */

void FUN_00101436(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101460 @ 00101460 */

void FUN_00101460(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_00101496 @ 00101496 */

void FUN_00101496(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_001014bd @ 001014bd */

void FUN_001014bd(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014e7 @ 001014e7 */

void FUN_001014e7(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_00101514 @ 00101514 */

void FUN_00101514(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_00101546 @ 00101546 */

void FUN_00101546(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_001015a8 @ 001015a8 */

ulong FUN_001015a8(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102098,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_00101688 @ 00101688 */

ulong FUN_00101688(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_001020a0,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_00101743 @ 00101743 */

undefined8 FUN_00101743(void)

{
  return 1;
}



/* FUN_0010174e @ 0010174e */

undefined8 FUN_0010174e(void)

{
  return 0;
}



/* FUN_00101759 @ 00101759 */

int FUN_00101759(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_00101777 @ 00101777 */

void FUN_00101777(void)

{
  return;
}



/* FUN_0010177e @ 0010177e */

void FUN_0010177e(void)

{
  return;
}



/* FUN_00101785 @ 00101785 */

void FUN_00101785(void)

{
  return;
}



/* FUN_0010178c @ 0010178c */

void FUN_0010178c(void)

{
  return;
}



/* FUN_00101793 @ 00101793 */

void FUN_00101793(void)

{
  return;
}



/* FUN_0010179a @ 0010179a */

void FUN_0010179a(void)

{
  return;
}



/* FUN_001017a1 @ 001017a1 */

void FUN_001017a1(void)

{
  return;
}



/* FUN_001017a8 @ 001017a8 */

void FUN_001017a8(void)

{
  return;
}



/* FUN_001017af @ 001017af */

void FUN_001017af(void)

{
  return;
}



/* FUN_001017b6 @ 001017b6 */

void FUN_001017b6(void)

{
  return;
}



/* FUN_001017bd @ 001017bd */

void FUN_001017bd(void)

{
  return;
}



/* FUN_001017c4 @ 001017c4 */

void FUN_001017c4(void)

{
  return;
}



/* FUN_001017cb @ 001017cb */

void FUN_001017cb(void)

{
  return;
}



/* FUN_001017d2 @ 001017d2 */

void FUN_001017d2(void)

{
  return;
}



/* FUN_001017d9 @ 001017d9 */

void FUN_001017d9(void)

{
  return;
}



/* FUN_001017e0 @ 001017e0 */

void FUN_001017e0(void)

{
  return;
}



/* FUN_001017e7 @ 001017e7 */

void FUN_001017e7(void)

{
  return;
}



/* FUN_001017ee @ 001017ee */

void FUN_001017ee(void)

{
  return;
}



/* _DT_FINI @ 001017f8 */

void _DT_FINI(void)

{
  return;
}




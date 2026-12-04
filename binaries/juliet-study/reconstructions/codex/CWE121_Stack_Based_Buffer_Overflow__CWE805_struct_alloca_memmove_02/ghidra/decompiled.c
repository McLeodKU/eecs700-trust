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
  
  __libc_start_main(FUN_001012b6,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  if (DAT_00104070 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104060);
  FUN_00101120();
  DAT_00104070 = 1;
  return;
}



/* FUN_001011d9 @ 001011d9 */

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



/* FUN_001012b6 @ 001012b6 */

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



/* FUN_00101305 @ 00101305 */

void FUN_00101305(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_00101327 @ 00101327 */

void FUN_00101327(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_00101358 @ 00101358 */

void FUN_00101358(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_0010137f @ 0010137f */

void FUN_0010137f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_001013aa @ 001013aa */

void FUN_001013aa(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_001013e1 @ 001013e1 */

void FUN_001013e1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_0010140b @ 0010140b */

void FUN_0010140b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_00101435 @ 00101435 */

void FUN_00101435(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_0010145f @ 0010145f */

void FUN_0010145f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101489 @ 00101489 */

void FUN_00101489(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_001014bf @ 001014bf */

void FUN_001014bf(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_001014e6 @ 001014e6 */

void FUN_001014e6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_00101510 @ 00101510 */

void FUN_00101510(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_0010153d @ 0010153d */

void FUN_0010153d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_0010156f @ 0010156f */

void FUN_0010156f(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_001015d1 @ 001015d1 */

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



/* FUN_001016b1 @ 001016b1 */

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



/* FUN_0010176c @ 0010176c */

undefined8 FUN_0010176c(void)

{
  return 1;
}



/* FUN_00101777 @ 00101777 */

undefined8 FUN_00101777(void)

{
  return 0;
}



/* FUN_00101782 @ 00101782 */

int FUN_00101782(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_001017a0 @ 001017a0 */

void FUN_001017a0(void)

{
  return;
}



/* FUN_001017a7 @ 001017a7 */

void FUN_001017a7(void)

{
  return;
}



/* FUN_001017ae @ 001017ae */

void FUN_001017ae(void)

{
  return;
}



/* FUN_001017b5 @ 001017b5 */

void FUN_001017b5(void)

{
  return;
}



/* FUN_001017bc @ 001017bc */

void FUN_001017bc(void)

{
  return;
}



/* FUN_001017c3 @ 001017c3 */

void FUN_001017c3(void)

{
  return;
}



/* FUN_001017ca @ 001017ca */

void FUN_001017ca(void)

{
  return;
}



/* FUN_001017d1 @ 001017d1 */

void FUN_001017d1(void)

{
  return;
}



/* FUN_001017d8 @ 001017d8 */

void FUN_001017d8(void)

{
  return;
}



/* FUN_001017df @ 001017df */

void FUN_001017df(void)

{
  return;
}



/* FUN_001017e6 @ 001017e6 */

void FUN_001017e6(void)

{
  return;
}



/* FUN_001017ed @ 001017ed */

void FUN_001017ed(void)

{
  return;
}



/* FUN_001017f4 @ 001017f4 */

void FUN_001017f4(void)

{
  return;
}



/* FUN_001017fb @ 001017fb */

void FUN_001017fb(void)

{
  return;
}



/* FUN_00101802 @ 00101802 */

void FUN_00101802(void)

{
  return;
}



/* FUN_00101809 @ 00101809 */

void FUN_00101809(void)

{
  return;
}



/* FUN_00101810 @ 00101810 */

void FUN_00101810(void)

{
  return;
}



/* FUN_00101817 @ 00101817 */

void FUN_00101817(void)

{
  return;
}



/* _DT_FINI @ 00101820 */

void _DT_FINI(void)

{
  return;
}




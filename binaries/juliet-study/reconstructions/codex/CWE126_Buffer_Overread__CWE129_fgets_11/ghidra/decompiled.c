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



/* entry @ 00101100 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_0010129c,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



/* FUN_00101130 @ 00101130 */

// WARNING: Removing unreachable block (ram,0x00101143)
// WARNING: Removing unreachable block (ram,0x0010114f)

void FUN_00101130(void)

{
  return;
}



/* FUN_00101160 @ 00101160 */

// WARNING: Removing unreachable block (ram,0x00101184)
// WARNING: Removing unreachable block (ram,0x00101190)

void FUN_00101160(void)

{
  return;
}



/* _FINI_0 @ 001011a0 */

void _FINI_0(void)

{
  if (DAT_00104088 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104068);
  FUN_00101130();
  DAT_00104088 = 1;
  return;
}



/* FUN_001011e9 @ 001011e9 */

void FUN_001011e9(void)

{
  int iVar1;
  char *pcVar2;
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  char local_1a [14];
  int local_c;
  
  local_c = -1;
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_1a[0] = '\0';
    local_1a[1] = '\0';
    local_1a[2] = '\0';
    local_1a[3] = '\0';
    local_1a[4] = '\0';
    local_1a[5] = '\0';
    local_1a[6] = '\0';
    local_1a[7] = '\0';
    local_1a[8] = '\0';
    local_1a[9] = '\0';
    local_1a[10] = '\0';
    local_1a[0xb] = '\0';
    local_1a[0xc] = '\0';
    local_1a[0xd] = '\0';
    pcVar2 = fgets(local_1a,0xe,stdin);
    if (pcVar2 == (char *)0x0) {
      FUN_001012eb("fgets() failed.");
    }
    else {
      local_c = atoi(local_1a);
    }
  }
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    if (local_c < 0) {
      FUN_001012eb("ERROR: Array index is negative");
    }
    else {
      FUN_0010133e(*(undefined4 *)(local_48 + (long)local_c * 4));
    }
  }
  return;
}



/* FUN_0010129c @ 0010129c */

undefined8 FUN_0010129c(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012eb("Calling bad()...");
  FUN_001011e9();
  FUN_001012eb("Finished bad()");
  return 0;
}



/* FUN_001012eb @ 001012eb */

void FUN_001012eb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_0010130d @ 0010130d */

void FUN_0010130d(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_0010133e @ 0010133e */

void FUN_0010133e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_00101365 @ 00101365 */

void FUN_00101365(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101390 @ 00101390 */

void FUN_00101390(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_001013c7 @ 001013c7 */

void FUN_001013c7(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013f1 @ 001013f1 */

void FUN_001013f1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_0010141b @ 0010141b */

void FUN_0010141b(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_00101445 @ 00101445 */

void FUN_00101445(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_0010146f @ 0010146f */

void FUN_0010146f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_001014a5 @ 001014a5 */

void FUN_001014a5(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_001014cc @ 001014cc */

void FUN_001014cc(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014f6 @ 001014f6 */

void FUN_001014f6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_00101523 @ 00101523 */

void FUN_00101523(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_00101555 @ 00101555 */

void FUN_00101555(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_001015b7 @ 001015b7 */

ulong FUN_001015b7(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_001020a0,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_00101697 @ 00101697 */

ulong FUN_00101697(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_001020a8,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_00101752 @ 00101752 */

undefined8 FUN_00101752(void)

{
  return 1;
}



/* FUN_0010175d @ 0010175d */

undefined8 FUN_0010175d(void)

{
  return 0;
}



/* FUN_00101768 @ 00101768 */

int FUN_00101768(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_00101786 @ 00101786 */

void FUN_00101786(void)

{
  return;
}



/* FUN_0010178d @ 0010178d */

void FUN_0010178d(void)

{
  return;
}



/* FUN_00101794 @ 00101794 */

void FUN_00101794(void)

{
  return;
}



/* FUN_0010179b @ 0010179b */

void FUN_0010179b(void)

{
  return;
}



/* FUN_001017a2 @ 001017a2 */

void FUN_001017a2(void)

{
  return;
}



/* FUN_001017a9 @ 001017a9 */

void FUN_001017a9(void)

{
  return;
}



/* FUN_001017b0 @ 001017b0 */

void FUN_001017b0(void)

{
  return;
}



/* FUN_001017b7 @ 001017b7 */

void FUN_001017b7(void)

{
  return;
}



/* FUN_001017be @ 001017be */

void FUN_001017be(void)

{
  return;
}



/* FUN_001017c5 @ 001017c5 */

void FUN_001017c5(void)

{
  return;
}



/* FUN_001017cc @ 001017cc */

void FUN_001017cc(void)

{
  return;
}



/* FUN_001017d3 @ 001017d3 */

void FUN_001017d3(void)

{
  return;
}



/* FUN_001017da @ 001017da */

void FUN_001017da(void)

{
  return;
}



/* FUN_001017e1 @ 001017e1 */

void FUN_001017e1(void)

{
  return;
}



/* FUN_001017e8 @ 001017e8 */

void FUN_001017e8(void)

{
  return;
}



/* FUN_001017ef @ 001017ef */

void FUN_001017ef(void)

{
  return;
}



/* FUN_001017f6 @ 001017f6 */

void FUN_001017f6(void)

{
  return;
}



/* FUN_001017fd @ 001017fd */

void FUN_001017fd(void)

{
  return;
}



/* _DT_FINI @ 00101804 */

void _DT_FINI(void)

{
  return;
}




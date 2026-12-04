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



/* entry @ 00101120 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_001012a1,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



/* FUN_00101150 @ 00101150 */

// WARNING: Removing unreachable block (ram,0x00101163)
// WARNING: Removing unreachable block (ram,0x0010116f)

void FUN_00101150(void)

{
  return;
}



/* FUN_00101180 @ 00101180 */

// WARNING: Removing unreachable block (ram,0x001011a4)
// WARNING: Removing unreachable block (ram,0x001011b0)

void FUN_00101180(void)

{
  return;
}



/* _FINI_0 @ 001011c0 */

void _FINI_0(void)

{
  if (DAT_00104088 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104078);
  FUN_00101150();
  DAT_00104088 = 1;
  return;
}



/* FUN_00101209 @ 00101209 */

undefined8 FUN_00101209(void)

{
  return 1;
}



/* FUN_00101214 @ 00101214 */

undefined8 FUN_00101214(void)

{
  return 0;
}



/* FUN_0010121f @ 0010121f */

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



/* FUN_001012a1 @ 001012a1 */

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



/* FUN_001012f0 @ 001012f0 */

void FUN_001012f0(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_00101312 @ 00101312 */

void FUN_00101312(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_00101343 @ 00101343 */

void FUN_00101343(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_0010136a @ 0010136a */

void FUN_0010136a(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101395 @ 00101395 */

void FUN_00101395(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_001013cc @ 001013cc */

void FUN_001013cc(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013f6 @ 001013f6 */

void FUN_001013f6(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_00101420 @ 00101420 */

void FUN_00101420(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_0010144a @ 0010144a */

void FUN_0010144a(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101474 @ 00101474 */

void FUN_00101474(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_001014aa @ 001014aa */

void FUN_001014aa(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_001014d1 @ 001014d1 */

void FUN_001014d1(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014fb @ 001014fb */

void FUN_001014fb(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_00101528 @ 00101528 */

void FUN_00101528(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_0010155a @ 0010155a */

void FUN_0010155a(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_001015bc @ 001015bc */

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



/* FUN_0010169c @ 0010169c */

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



/* FUN_00101757 @ 00101757 */

undefined8 FUN_00101757(void)

{
  return 1;
}



/* FUN_00101762 @ 00101762 */

undefined8 FUN_00101762(void)

{
  return 0;
}



/* FUN_0010176d @ 0010176d */

int FUN_0010176d(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_0010178b @ 0010178b */

void FUN_0010178b(void)

{
  return;
}



/* FUN_00101792 @ 00101792 */

void FUN_00101792(void)

{
  return;
}



/* FUN_00101799 @ 00101799 */

void FUN_00101799(void)

{
  return;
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



/* _DT_FINI @ 0010180c */

void _DT_FINI(void)

{
  return;
}




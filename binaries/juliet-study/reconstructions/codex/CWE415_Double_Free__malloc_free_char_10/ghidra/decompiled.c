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
  
  __libc_start_main(FUN_00101257,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  undefined8 local_10;
  
  local_10 = (void *)0x0;
  if (DAT_00104078 != 0) {
    local_10 = malloc(100);
    if (local_10 == (void *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
    free(local_10);
  }
  if (DAT_00104078 != 0) {
    free(local_10);
  }
  return;
}



/* FUN_00101257 @ 00101257 */

undefined8 FUN_00101257(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012a6("Calling bad()...");
  FUN_001011f9();
  FUN_001012a6("Finished bad()");
  return 0;
}



/* FUN_001012a6 @ 001012a6 */

void FUN_001012a6(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_001012c8 @ 001012c8 */

void FUN_001012c8(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_001012f9 @ 001012f9 */

void FUN_001012f9(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_00101320 @ 00101320 */

void FUN_00101320(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_0010134b @ 0010134b */

void FUN_0010134b(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_00101382 @ 00101382 */

void FUN_00101382(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013ac @ 001013ac */

void FUN_001013ac(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_001013d6 @ 001013d6 */

void FUN_001013d6(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_00101400 @ 00101400 */

void FUN_00101400(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_0010142a @ 0010142a */

void FUN_0010142a(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_00101460 @ 00101460 */

void FUN_00101460(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_00101487 @ 00101487 */

void FUN_00101487(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_001014b1 @ 001014b1 */

void FUN_001014b1(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_001014de @ 001014de */

void FUN_001014de(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_00101510 @ 00101510 */

void FUN_00101510(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_00101572 @ 00101572 */

ulong FUN_00101572(long param_1,ulong param_2,long param_3)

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



/* FUN_00101652 @ 00101652 */

ulong FUN_00101652(long param_1,ulong param_2,long param_3)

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



/* FUN_0010170d @ 0010170d */

undefined8 FUN_0010170d(void)

{
  return 1;
}



/* FUN_00101718 @ 00101718 */

undefined8 FUN_00101718(void)

{
  return 0;
}



/* FUN_00101723 @ 00101723 */

int FUN_00101723(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_00101741 @ 00101741 */

void FUN_00101741(void)

{
  return;
}



/* FUN_00101748 @ 00101748 */

void FUN_00101748(void)

{
  return;
}



/* FUN_0010174f @ 0010174f */

void FUN_0010174f(void)

{
  return;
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



/* _DT_FINI @ 001017c0 */

void _DT_FINI(void)

{
  return;
}




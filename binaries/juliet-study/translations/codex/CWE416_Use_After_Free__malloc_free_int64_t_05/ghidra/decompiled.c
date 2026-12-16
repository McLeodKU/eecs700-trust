/* Native Ghidra decompiler output. Each function body below is preserved exactly as returned. */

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
  
  __libc_start_main(FUN_0010128a,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  if (DAT_00104088 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104070);
  FUN_00101140();
  DAT_00104088 = 1;
  return;
}


/* FUN_001011f9 @ 001011f9 */

void FUN_001011f9(void)

{
  ulong local_18;
  undefined8 *local_10;
  
  local_10 = (undefined8 *)0x0;
  if (DAT_00104078 != 0) {
    local_10 = malloc(800);
    if (local_10 == (undefined8 *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
    for (local_18 = 0; local_18 < 100; local_18 = local_18 + 1) {
      local_10[local_18] = 5;
    }
    free(local_10);
  }
  if (DAT_00104078 != 0) {
    FUN_001013df(*local_10);
  }
  return;
}


/* FUN_0010128a @ 0010128a */

undefined8 FUN_0010128a(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012d9("Calling bad()...");
  FUN_001011f9();
  FUN_001012d9("Finished bad()");
  return 0;
}


/* FUN_001012d9 @ 001012d9 */

void FUN_001012d9(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* FUN_001012fb @ 001012fb */

void FUN_001012fb(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* FUN_0010132c @ 0010132c */

void FUN_0010132c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* FUN_00101353 @ 00101353 */

void FUN_00101353(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* FUN_0010137e @ 0010137e */

void FUN_0010137e(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* FUN_001013b5 @ 001013b5 */

void FUN_001013b5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* FUN_001013df @ 001013df */

void FUN_001013df(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* FUN_00101409 @ 00101409 */

void FUN_00101409(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* FUN_00101433 @ 00101433 */

void FUN_00101433(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* FUN_0010145d @ 0010145d */

void FUN_0010145d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* FUN_00101493 @ 00101493 */

void FUN_00101493(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* FUN_001014ba @ 001014ba */

void FUN_001014ba(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* FUN_001014e4 @ 001014e4 */

void FUN_001014e4(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* FUN_00101511 @ 00101511 */

void FUN_00101511(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* FUN_00101543 @ 00101543 */

void FUN_00101543(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* FUN_001015a5 @ 001015a5 */

ulong FUN_001015a5(long param_1,ulong param_2,long param_3)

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


/* FUN_00101685 @ 00101685 */

ulong FUN_00101685(long param_1,ulong param_2,long param_3)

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


/* FUN_00101740 @ 00101740 */

undefined8 FUN_00101740(void)

{
  return 1;
}


/* FUN_0010174b @ 0010174b */

undefined8 FUN_0010174b(void)

{
  return 0;
}


/* FUN_00101756 @ 00101756 */

int FUN_00101756(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


/* FUN_00101774 @ 00101774 */

void FUN_00101774(void)

{
  return;
}


/* FUN_0010177b @ 0010177b */

void FUN_0010177b(void)

{
  return;
}


/* FUN_00101782 @ 00101782 */

void FUN_00101782(void)

{
  return;
}


/* FUN_00101789 @ 00101789 */

void FUN_00101789(void)

{
  return;
}


/* FUN_00101790 @ 00101790 */

void FUN_00101790(void)

{
  return;
}


/* FUN_00101797 @ 00101797 */

void FUN_00101797(void)

{
  return;
}


/* FUN_0010179e @ 0010179e */

void FUN_0010179e(void)

{
  return;
}


/* FUN_001017a5 @ 001017a5 */

void FUN_001017a5(void)

{
  return;
}


/* FUN_001017ac @ 001017ac */

void FUN_001017ac(void)

{
  return;
}


/* FUN_001017b3 @ 001017b3 */

void FUN_001017b3(void)

{
  return;
}


/* FUN_001017ba @ 001017ba */

void FUN_001017ba(void)

{
  return;
}


/* FUN_001017c1 @ 001017c1 */

void FUN_001017c1(void)

{
  return;
}


/* FUN_001017c8 @ 001017c8 */

void FUN_001017c8(void)

{
  return;
}


/* FUN_001017cf @ 001017cf */

void FUN_001017cf(void)

{
  return;
}


/* FUN_001017d6 @ 001017d6 */

void FUN_001017d6(void)

{
  return;
}


/* FUN_001017dd @ 001017dd */

void FUN_001017dd(void)

{
  return;
}


/* FUN_001017e4 @ 001017e4 */

void FUN_001017e4(void)

{
  return;
}


/* FUN_001017eb @ 001017eb */

void FUN_001017eb(void)

{
  return;
}


/* _DT_FINI @ 001017f4 */

void _DT_FINI(void)

{
  return;
}




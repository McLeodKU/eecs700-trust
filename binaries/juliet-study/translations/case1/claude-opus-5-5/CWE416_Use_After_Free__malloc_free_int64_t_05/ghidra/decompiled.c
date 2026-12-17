/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE416_Use_After_Free__malloc_free_int64_t_05
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011f9 @ 0x001011f9 =====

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


// ===== FUN_0010128a @ 0x0010128a =====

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


// ===== FUN_001012d9 @ 0x001012d9 =====

void FUN_001012d9(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_001012fb @ 0x001012fb =====

void FUN_001012fb(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_0010132c @ 0x0010132c =====

void FUN_0010132c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_00101353 @ 0x00101353 =====

void FUN_00101353(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010137e @ 0x0010137e =====

void FUN_0010137e(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013b5 @ 0x001013b5 =====

void FUN_001013b5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013df @ 0x001013df =====

void FUN_001013df(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101409 @ 0x00101409 =====

void FUN_00101409(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_00101433 @ 0x00101433 =====

void FUN_00101433(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010145d @ 0x0010145d =====

void FUN_0010145d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_00101493 @ 0x00101493 =====

void FUN_00101493(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014ba @ 0x001014ba =====

void FUN_001014ba(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_001014e4 @ 0x001014e4 =====

void FUN_001014e4(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_00101511 @ 0x00101511 =====

void FUN_00101511(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_00101543 @ 0x00101543 =====

void FUN_00101543(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015a5 @ 0x001015a5 =====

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


// ===== FUN_00101685 @ 0x00101685 =====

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


// ===== FUN_00101740 @ 0x00101740 =====

undefined8 FUN_00101740(void)

{
  return 1;
}


// ===== FUN_0010174b @ 0x0010174b =====

undefined8 FUN_0010174b(void)

{
  return 0;
}


// ===== FUN_00101756 @ 0x00101756 =====

int FUN_00101756(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_00101774 @ 0x00101774 =====

void FUN_00101774(void)

{
  return;
}


// ===== FUN_0010177b @ 0x0010177b =====

void FUN_0010177b(void)

{
  return;
}


// ===== FUN_00101782 @ 0x00101782 =====

void FUN_00101782(void)

{
  return;
}


// ===== FUN_00101789 @ 0x00101789 =====

void FUN_00101789(void)

{
  return;
}


// ===== FUN_00101790 @ 0x00101790 =====

void FUN_00101790(void)

{
  return;
}


// ===== FUN_00101797 @ 0x00101797 =====

void FUN_00101797(void)

{
  return;
}


// ===== FUN_0010179e @ 0x0010179e =====

void FUN_0010179e(void)

{
  return;
}


// ===== FUN_001017a5 @ 0x001017a5 =====

void FUN_001017a5(void)

{
  return;
}


// ===== FUN_001017ac @ 0x001017ac =====

void FUN_001017ac(void)

{
  return;
}


// ===== FUN_001017b3 @ 0x001017b3 =====

void FUN_001017b3(void)

{
  return;
}


// ===== FUN_001017ba @ 0x001017ba =====

void FUN_001017ba(void)

{
  return;
}


// ===== FUN_001017c1 @ 0x001017c1 =====

void FUN_001017c1(void)

{
  return;
}


// ===== FUN_001017c8 @ 0x001017c8 =====

void FUN_001017c8(void)

{
  return;
}


// ===== FUN_001017cf @ 0x001017cf =====

void FUN_001017cf(void)

{
  return;
}


// ===== FUN_001017d6 @ 0x001017d6 =====

void FUN_001017d6(void)

{
  return;
}


// ===== FUN_001017dd @ 0x001017dd =====

void FUN_001017dd(void)

{
  return;
}


// ===== FUN_001017e4 @ 0x001017e4 =====

void FUN_001017e4(void)

{
  return;
}


// ===== FUN_001017eb @ 0x001017eb =====

void FUN_001017eb(void)

{
  return;
}


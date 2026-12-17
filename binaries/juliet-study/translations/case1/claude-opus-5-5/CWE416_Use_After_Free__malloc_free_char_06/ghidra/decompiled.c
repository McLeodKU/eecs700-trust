/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE416_Use_After_Free__malloc_free_char_06
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_00101209 @ 0x00101209 =====

void FUN_00101209(void)

{
  void *__s;
  
  __s = malloc(100);
  if (__s != (void *)0x0) {
    memset(__s,0x41,99);
    *(undefined1 *)((long)__s + 99) = 0;
    free(__s);
    FUN_001012d7(__s);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}


// ===== FUN_00101288 @ 0x00101288 =====

undefined8 FUN_00101288(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012d7("Calling bad()...");
  FUN_00101209();
  FUN_001012d7("Finished bad()");
  return 0;
}


// ===== FUN_001012d7 @ 0x001012d7 =====

void FUN_001012d7(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_001012f9 @ 0x001012f9 =====

void FUN_001012f9(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_0010132a @ 0x0010132a =====

void FUN_0010132a(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_00101351 @ 0x00101351 =====

void FUN_00101351(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010137c @ 0x0010137c =====

void FUN_0010137c(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013b3 @ 0x001013b3 =====

void FUN_001013b3(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013dd @ 0x001013dd =====

void FUN_001013dd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101407 @ 0x00101407 =====

void FUN_00101407(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_00101431 @ 0x00101431 =====

void FUN_00101431(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010145b @ 0x0010145b =====

void FUN_0010145b(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_00101491 @ 0x00101491 =====

void FUN_00101491(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014b8 @ 0x001014b8 =====

void FUN_001014b8(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_001014e2 @ 0x001014e2 =====

void FUN_001014e2(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_0010150f @ 0x0010150f =====

void FUN_0010150f(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_00101541 @ 0x00101541 =====

void FUN_00101541(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015a3 @ 0x001015a3 =====

ulong FUN_001015a3(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102070,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_00101683 @ 0x00101683 =====

ulong FUN_00101683(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102078,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_0010173e @ 0x0010173e =====

undefined8 FUN_0010173e(void)

{
  return 1;
}


// ===== FUN_00101749 @ 0x00101749 =====

undefined8 FUN_00101749(void)

{
  return 0;
}


// ===== FUN_00101754 @ 0x00101754 =====

int FUN_00101754(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_00101772 @ 0x00101772 =====

void FUN_00101772(void)

{
  return;
}


// ===== FUN_00101779 @ 0x00101779 =====

void FUN_00101779(void)

{
  return;
}


// ===== FUN_00101780 @ 0x00101780 =====

void FUN_00101780(void)

{
  return;
}


// ===== FUN_00101787 @ 0x00101787 =====

void FUN_00101787(void)

{
  return;
}


// ===== FUN_0010178e @ 0x0010178e =====

void FUN_0010178e(void)

{
  return;
}


// ===== FUN_00101795 @ 0x00101795 =====

void FUN_00101795(void)

{
  return;
}


// ===== FUN_0010179c @ 0x0010179c =====

void FUN_0010179c(void)

{
  return;
}


// ===== FUN_001017a3 @ 0x001017a3 =====

void FUN_001017a3(void)

{
  return;
}


// ===== FUN_001017aa @ 0x001017aa =====

void FUN_001017aa(void)

{
  return;
}


// ===== FUN_001017b1 @ 0x001017b1 =====

void FUN_001017b1(void)

{
  return;
}


// ===== FUN_001017b8 @ 0x001017b8 =====

void FUN_001017b8(void)

{
  return;
}


// ===== FUN_001017bf @ 0x001017bf =====

void FUN_001017bf(void)

{
  return;
}


// ===== FUN_001017c6 @ 0x001017c6 =====

void FUN_001017c6(void)

{
  return;
}


// ===== FUN_001017cd @ 0x001017cd =====

void FUN_001017cd(void)

{
  return;
}


// ===== FUN_001017d4 @ 0x001017d4 =====

void FUN_001017d4(void)

{
  return;
}


// ===== FUN_001017db @ 0x001017db =====

void FUN_001017db(void)

{
  return;
}


// ===== FUN_001017e2 @ 0x001017e2 =====

void FUN_001017e2(void)

{
  return;
}


// ===== FUN_001017e9 @ 0x001017e9 =====

void FUN_001017e9(void)

{
  return;
}


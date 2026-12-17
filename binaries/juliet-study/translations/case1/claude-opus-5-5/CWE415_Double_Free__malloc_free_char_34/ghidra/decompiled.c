/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE415_Double_Free__malloc_free_char_34
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011f9 @ 0x001011f9 =====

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


// ===== FUN_00101253 @ 0x00101253 =====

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


// ===== FUN_001012a2 @ 0x001012a2 =====

void FUN_001012a2(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_001012c4 @ 0x001012c4 =====

void FUN_001012c4(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_001012f5 @ 0x001012f5 =====

void FUN_001012f5(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_0010131c @ 0x0010131c =====

void FUN_0010131c(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101347 @ 0x00101347 =====

void FUN_00101347(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_0010137e @ 0x0010137e =====

void FUN_0010137e(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013a8 @ 0x001013a8 =====

void FUN_001013a8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013d2 @ 0x001013d2 =====

void FUN_001013d2(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_001013fc @ 0x001013fc =====

void FUN_001013fc(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101426 @ 0x00101426 =====

void FUN_00101426(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_0010145c @ 0x0010145c =====

void FUN_0010145c(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_00101483 @ 0x00101483 =====

void FUN_00101483(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_001014ad @ 0x001014ad =====

void FUN_001014ad(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_001014da @ 0x001014da =====

void FUN_001014da(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_0010150c @ 0x0010150c =====

void FUN_0010150c(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_0010156e @ 0x0010156e =====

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


// ===== FUN_0010164e @ 0x0010164e =====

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


// ===== FUN_00101709 @ 0x00101709 =====

undefined8 FUN_00101709(void)

{
  return 1;
}


// ===== FUN_00101714 @ 0x00101714 =====

undefined8 FUN_00101714(void)

{
  return 0;
}


// ===== FUN_0010171f @ 0x0010171f =====

int FUN_0010171f(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_0010173d @ 0x0010173d =====

void FUN_0010173d(void)

{
  return;
}


// ===== FUN_00101744 @ 0x00101744 =====

void FUN_00101744(void)

{
  return;
}


// ===== FUN_0010174b @ 0x0010174b =====

void FUN_0010174b(void)

{
  return;
}


// ===== FUN_00101752 @ 0x00101752 =====

void FUN_00101752(void)

{
  return;
}


// ===== FUN_00101759 @ 0x00101759 =====

void FUN_00101759(void)

{
  return;
}


// ===== FUN_00101760 @ 0x00101760 =====

void FUN_00101760(void)

{
  return;
}


// ===== FUN_00101767 @ 0x00101767 =====

void FUN_00101767(void)

{
  return;
}


// ===== FUN_0010176e @ 0x0010176e =====

void FUN_0010176e(void)

{
  return;
}


// ===== FUN_00101775 @ 0x00101775 =====

void FUN_00101775(void)

{
  return;
}


// ===== FUN_0010177c @ 0x0010177c =====

void FUN_0010177c(void)

{
  return;
}


// ===== FUN_00101783 @ 0x00101783 =====

void FUN_00101783(void)

{
  return;
}


// ===== FUN_0010178a @ 0x0010178a =====

void FUN_0010178a(void)

{
  return;
}


// ===== FUN_00101791 @ 0x00101791 =====

void FUN_00101791(void)

{
  return;
}


// ===== FUN_00101798 @ 0x00101798 =====

void FUN_00101798(void)

{
  return;
}


// ===== FUN_0010179f @ 0x0010179f =====

void FUN_0010179f(void)

{
  return;
}


// ===== FUN_001017a6 @ 0x001017a6 =====

void FUN_001017a6(void)

{
  return;
}


// ===== FUN_001017ad @ 0x001017ad =====

void FUN_001017ad(void)

{
  return;
}


// ===== FUN_001017b4 @ 0x001017b4 =====

void FUN_001017b4(void)

{
  return;
}


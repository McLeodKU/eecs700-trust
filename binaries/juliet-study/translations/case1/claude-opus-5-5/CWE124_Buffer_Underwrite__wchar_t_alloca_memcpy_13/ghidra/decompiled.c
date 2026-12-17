/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011e9 @ 0x001011e9 =====

void FUN_001011e9(void)

{
  wchar_t awStack_340 [102];
  wchar_t local_1a8 [99];
  undefined4 local_1c;
  wchar_t *local_18;
  wchar_t *local_10;
  
  local_18 = awStack_340;
  wmemset(local_18,L'A',99);
  local_18[99] = L'\0';
  local_10 = local_18 + -8;
  wmemset(local_1a8,L'C',99);
  local_1c = 0;
  memcpy(local_10,local_1a8,400);
  local_10[99] = L'\0';
  FUN_00101332(local_10);
  return;
}


// ===== FUN_001012c1 @ 0x001012c1 =====

undefined8 FUN_001012c1(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101310("Calling bad()...");
  FUN_001011e9();
  FUN_00101310("Finished bad()");
  return 0;
}


// ===== FUN_00101310 @ 0x00101310 =====

void FUN_00101310(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_00101332 @ 0x00101332 =====

void FUN_00101332(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_00101363 @ 0x00101363 =====

void FUN_00101363(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_0010138a @ 0x0010138a =====

void FUN_0010138a(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_001013b5 @ 0x001013b5 =====

void FUN_001013b5(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013ec @ 0x001013ec =====

void FUN_001013ec(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101416 @ 0x00101416 =====

void FUN_00101416(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101440 @ 0x00101440 =====

void FUN_00101440(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_0010146a @ 0x0010146a =====

void FUN_0010146a(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101494 @ 0x00101494 =====

void FUN_00101494(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_001014ca @ 0x001014ca =====

void FUN_001014ca(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014f1 @ 0x001014f1 =====

void FUN_001014f1(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_0010151b @ 0x0010151b =====

void FUN_0010151b(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_00101548 @ 0x00101548 =====

void FUN_00101548(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_0010157a @ 0x0010157a =====

void FUN_0010157a(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015dc @ 0x001015dc =====

ulong FUN_001015dc(long param_1,ulong param_2,long param_3)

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


// ===== FUN_001016bc @ 0x001016bc =====

ulong FUN_001016bc(long param_1,ulong param_2,long param_3)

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


// ===== FUN_00101777 @ 0x00101777 =====

undefined8 FUN_00101777(void)

{
  return 1;
}


// ===== FUN_00101782 @ 0x00101782 =====

undefined8 FUN_00101782(void)

{
  return 0;
}


// ===== FUN_0010178d @ 0x0010178d =====

int FUN_0010178d(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_001017ab @ 0x001017ab =====

void FUN_001017ab(void)

{
  return;
}


// ===== FUN_001017b2 @ 0x001017b2 =====

void FUN_001017b2(void)

{
  return;
}


// ===== FUN_001017b9 @ 0x001017b9 =====

void FUN_001017b9(void)

{
  return;
}


// ===== FUN_001017c0 @ 0x001017c0 =====

void FUN_001017c0(void)

{
  return;
}


// ===== FUN_001017c7 @ 0x001017c7 =====

void FUN_001017c7(void)

{
  return;
}


// ===== FUN_001017ce @ 0x001017ce =====

void FUN_001017ce(void)

{
  return;
}


// ===== FUN_001017d5 @ 0x001017d5 =====

void FUN_001017d5(void)

{
  return;
}


// ===== FUN_001017dc @ 0x001017dc =====

void FUN_001017dc(void)

{
  return;
}


// ===== FUN_001017e3 @ 0x001017e3 =====

void FUN_001017e3(void)

{
  return;
}


// ===== FUN_001017ea @ 0x001017ea =====

void FUN_001017ea(void)

{
  return;
}


// ===== FUN_001017f1 @ 0x001017f1 =====

void FUN_001017f1(void)

{
  return;
}


// ===== FUN_001017f8 @ 0x001017f8 =====

void FUN_001017f8(void)

{
  return;
}


// ===== FUN_001017ff @ 0x001017ff =====

void FUN_001017ff(void)

{
  return;
}


// ===== FUN_00101806 @ 0x00101806 =====

void FUN_00101806(void)

{
  return;
}


// ===== FUN_0010180d @ 0x0010180d =====

void FUN_0010180d(void)

{
  return;
}


// ===== FUN_00101814 @ 0x00101814 =====

void FUN_00101814(void)

{
  return;
}


// ===== FUN_0010181b @ 0x0010181b =====

void FUN_0010181b(void)

{
  return;
}


// ===== FUN_00101822 @ 0x00101822 =====

void FUN_00101822(void)

{
  return;
}


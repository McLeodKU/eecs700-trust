/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011d9 @ 0x001011d9 =====

void FUN_001011d9(void)

{
  undefined1 auStack_80 [32];
  undefined1 auStack_60 [37];
  char local_3b [11];
  size_t local_30;
  undefined1 *local_28;
  undefined1 *local_20;
  ulong local_18;
  undefined1 *local_10;
  
  local_20 = auStack_60;
  local_28 = auStack_80;
  auStack_60[0] = 0;
  builtin_strncpy(local_3b,"AAAAAAAAAA",0xb);
  local_10 = local_20;
  local_30 = strlen(local_3b);
  for (local_18 = 0; local_18 < local_30 + 1; local_18 = local_18 + 1) {
    local_10[local_18] = local_3b[local_18];
  }
  FUN_0010131e(local_10);
  return;
}


// ===== FUN_001012cf @ 0x001012cf =====

undefined8 FUN_001012cf(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010131e("Calling bad()...");
  FUN_001011d9();
  FUN_0010131e("Finished bad()");
  return 0;
}


// ===== FUN_0010131e @ 0x0010131e =====

void FUN_0010131e(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_00101340 @ 0x00101340 =====

void FUN_00101340(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_00101371 @ 0x00101371 =====

void FUN_00101371(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_00101398 @ 0x00101398 =====

void FUN_00101398(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_001013c3 @ 0x001013c3 =====

void FUN_001013c3(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013fa @ 0x001013fa =====

void FUN_001013fa(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101424 @ 0x00101424 =====

void FUN_00101424(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_0010144e @ 0x0010144e =====

void FUN_0010144e(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_00101478 @ 0x00101478 =====

void FUN_00101478(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_001014a2 @ 0x001014a2 =====

void FUN_001014a2(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_001014d8 @ 0x001014d8 =====

void FUN_001014d8(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014ff @ 0x001014ff =====

void FUN_001014ff(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_00101529 @ 0x00101529 =====

void FUN_00101529(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_00101556 @ 0x00101556 =====

void FUN_00101556(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_00101588 @ 0x00101588 =====

void FUN_00101588(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015ea @ 0x001015ea =====

ulong FUN_001015ea(long param_1,ulong param_2,long param_3)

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


// ===== FUN_001016ca @ 0x001016ca =====

ulong FUN_001016ca(long param_1,ulong param_2,long param_3)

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


// ===== FUN_00101785 @ 0x00101785 =====

undefined8 FUN_00101785(void)

{
  return 1;
}


// ===== FUN_00101790 @ 0x00101790 =====

undefined8 FUN_00101790(void)

{
  return 0;
}


// ===== FUN_0010179b @ 0x0010179b =====

int FUN_0010179b(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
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


// ===== FUN_00101829 @ 0x00101829 =====

void FUN_00101829(void)

{
  return;
}


// ===== FUN_00101830 @ 0x00101830 =====

void FUN_00101830(void)

{
  return;
}


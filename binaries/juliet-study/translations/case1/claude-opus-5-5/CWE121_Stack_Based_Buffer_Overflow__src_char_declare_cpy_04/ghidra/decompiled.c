/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011e9 @ 0x001011e9 =====

void FUN_001011e9(void)

{
  char local_b8 [64];
  char local_78 [104];
  char *local_10;
  
  local_10 = local_78;
  memset(local_10,0x41,99);
  local_10[99] = '\0';
  local_b8[0] = '\0';
  local_b8[1] = '\0';
  local_b8[2] = '\0';
  local_b8[3] = '\0';
  local_b8[4] = '\0';
  local_b8[5] = '\0';
  local_b8[6] = '\0';
  local_b8[7] = '\0';
  local_b8[8] = '\0';
  local_b8[9] = '\0';
  local_b8[0xa] = '\0';
  local_b8[0xb] = '\0';
  local_b8[0xc] = '\0';
  local_b8[0xd] = '\0';
  local_b8[0xe] = '\0';
  local_b8[0xf] = '\0';
  local_b8[0x10] = '\0';
  local_b8[0x11] = '\0';
  local_b8[0x12] = '\0';
  local_b8[0x13] = '\0';
  local_b8[0x14] = '\0';
  local_b8[0x15] = '\0';
  local_b8[0x16] = '\0';
  local_b8[0x17] = '\0';
  local_b8[0x18] = '\0';
  local_b8[0x19] = '\0';
  local_b8[0x1a] = '\0';
  local_b8[0x1b] = '\0';
  local_b8[0x1c] = '\0';
  local_b8[0x1d] = '\0';
  local_b8[0x1e] = '\0';
  local_b8[0x1f] = '\0';
  local_b8[0x20] = '\0';
  local_b8[0x21] = '\0';
  local_b8[0x22] = '\0';
  local_b8[0x23] = '\0';
  local_b8[0x24] = '\0';
  local_b8[0x25] = '\0';
  local_b8[0x26] = '\0';
  local_b8[0x27] = '\0';
  local_b8[0x28] = '\0';
  local_b8[0x29] = '\0';
  local_b8[0x2a] = '\0';
  local_b8[0x2b] = '\0';
  local_b8[0x2c] = '\0';
  local_b8[0x2d] = '\0';
  local_b8[0x2e] = '\0';
  local_b8[0x2f] = '\0';
  local_b8[0x30] = '\0';
  local_b8[0x31] = '\0';
  strcpy(local_b8,local_10);
  FUN_001012e2(local_10);
  return;
}


// ===== FUN_00101293 @ 0x00101293 =====

undefined8 FUN_00101293(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012e2("Calling bad()...");
  FUN_001011e9();
  FUN_001012e2("Finished bad()");
  return 0;
}


// ===== FUN_001012e2 @ 0x001012e2 =====

void FUN_001012e2(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_00101304 @ 0x00101304 =====

void FUN_00101304(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_00101335 @ 0x00101335 =====

void FUN_00101335(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_0010135c @ 0x0010135c =====

void FUN_0010135c(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101387 @ 0x00101387 =====

void FUN_00101387(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013be @ 0x001013be =====

void FUN_001013be(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013e8 @ 0x001013e8 =====

void FUN_001013e8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101412 @ 0x00101412 =====

void FUN_00101412(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_0010143c @ 0x0010143c =====

void FUN_0010143c(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101466 @ 0x00101466 =====

void FUN_00101466(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_0010149c @ 0x0010149c =====

void FUN_0010149c(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014c3 @ 0x001014c3 =====

void FUN_001014c3(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_001014ed @ 0x001014ed =====

void FUN_001014ed(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_0010151a @ 0x0010151a =====

void FUN_0010151a(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_0010154c @ 0x0010154c =====

void FUN_0010154c(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015ae @ 0x001015ae =====

ulong FUN_001015ae(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102074,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_0010168e @ 0x0010168e =====

ulong FUN_0010168e(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_0010207c,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_00101749 @ 0x00101749 =====

undefined8 FUN_00101749(void)

{
  return 1;
}


// ===== FUN_00101754 @ 0x00101754 =====

undefined8 FUN_00101754(void)

{
  return 0;
}


// ===== FUN_0010175f @ 0x0010175f =====

int FUN_0010175f(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_0010177d @ 0x0010177d =====

void FUN_0010177d(void)

{
  return;
}


// ===== FUN_00101784 @ 0x00101784 =====

void FUN_00101784(void)

{
  return;
}


// ===== FUN_0010178b @ 0x0010178b =====

void FUN_0010178b(void)

{
  return;
}


// ===== FUN_00101792 @ 0x00101792 =====

void FUN_00101792(void)

{
  return;
}


// ===== FUN_00101799 @ 0x00101799 =====

void FUN_00101799(void)

{
  return;
}


// ===== FUN_001017a0 @ 0x001017a0 =====

void FUN_001017a0(void)

{
  return;
}


// ===== FUN_001017a7 @ 0x001017a7 =====

void FUN_001017a7(void)

{
  return;
}


// ===== FUN_001017ae @ 0x001017ae =====

void FUN_001017ae(void)

{
  return;
}


// ===== FUN_001017b5 @ 0x001017b5 =====

void FUN_001017b5(void)

{
  return;
}


// ===== FUN_001017bc @ 0x001017bc =====

void FUN_001017bc(void)

{
  return;
}


// ===== FUN_001017c3 @ 0x001017c3 =====

void FUN_001017c3(void)

{
  return;
}


// ===== FUN_001017ca @ 0x001017ca =====

void FUN_001017ca(void)

{
  return;
}


// ===== FUN_001017d1 @ 0x001017d1 =====

void FUN_001017d1(void)

{
  return;
}


// ===== FUN_001017d8 @ 0x001017d8 =====

void FUN_001017d8(void)

{
  return;
}


// ===== FUN_001017df @ 0x001017df =====

void FUN_001017df(void)

{
  return;
}


// ===== FUN_001017e6 @ 0x001017e6 =====

void FUN_001017e6(void)

{
  return;
}


// ===== FUN_001017ed @ 0x001017ed =====

void FUN_001017ed(void)

{
  return;
}


// ===== FUN_001017f4 @ 0x001017f4 =====

void FUN_001017f4(void)

{
  return;
}


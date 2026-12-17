/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE127_Buffer_Underread__CWE839_negative_07
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011c9 @ 0x001011c9 =====

// WARNING: Removing unreachable block (ram,0x0010121e)

void FUN_001011c9(void)

{
  undefined4 uStack_4c;
  
  if (DAT_00104060 == 5) {
    FUN_001012d2(uStack_4c);
  }
  return;
}


// ===== FUN_00101230 @ 0x00101230 =====

undefined8 FUN_00101230(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010127f("Calling bad()...");
  FUN_001011c9();
  FUN_0010127f("Finished bad()");
  return 0;
}


// ===== FUN_0010127f @ 0x0010127f =====

void FUN_0010127f(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_001012a1 @ 0x001012a1 =====

void FUN_001012a1(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_001012d2 @ 0x001012d2 =====

void FUN_001012d2(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_001012f9 @ 0x001012f9 =====

void FUN_001012f9(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101324 @ 0x00101324 =====

void FUN_00101324(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_0010135b @ 0x0010135b =====

void FUN_0010135b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101385 @ 0x00101385 =====

void FUN_00101385(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013af @ 0x001013af =====

void FUN_001013af(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_001013d9 @ 0x001013d9 =====

void FUN_001013d9(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101403 @ 0x00101403 =====

void FUN_00101403(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_00101439 @ 0x00101439 =====

void FUN_00101439(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_00101460 @ 0x00101460 =====

void FUN_00101460(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_0010148a @ 0x0010148a =====

void FUN_0010148a(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_001014b7 @ 0x001014b7 =====

void FUN_001014b7(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_001014e9 @ 0x001014e9 =====

void FUN_001014e9(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_0010154b @ 0x0010154b =====

ulong FUN_0010154b(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102090,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_0010162b @ 0x0010162b =====

ulong FUN_0010162b(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102098,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_001016e6 @ 0x001016e6 =====

undefined8 FUN_001016e6(void)

{
  return 1;
}


// ===== FUN_001016f1 @ 0x001016f1 =====

undefined8 FUN_001016f1(void)

{
  return 0;
}


// ===== FUN_001016fc @ 0x001016fc =====

int FUN_001016fc(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_0010171a @ 0x0010171a =====

void FUN_0010171a(void)

{
  return;
}


// ===== FUN_00101721 @ 0x00101721 =====

void FUN_00101721(void)

{
  return;
}


// ===== FUN_00101728 @ 0x00101728 =====

void FUN_00101728(void)

{
  return;
}


// ===== FUN_0010172f @ 0x0010172f =====

void FUN_0010172f(void)

{
  return;
}


// ===== FUN_00101736 @ 0x00101736 =====

void FUN_00101736(void)

{
  return;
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


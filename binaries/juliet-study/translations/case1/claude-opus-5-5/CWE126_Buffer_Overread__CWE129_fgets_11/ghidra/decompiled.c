/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE126_Buffer_Overread__CWE129_fgets_11
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_001011e9 @ 0x001011e9 =====

void FUN_001011e9(void)

{
  int iVar1;
  char *pcVar2;
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  char local_1a [14];
  int local_c;
  
  local_c = -1;
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_1a[0] = '\0';
    local_1a[1] = '\0';
    local_1a[2] = '\0';
    local_1a[3] = '\0';
    local_1a[4] = '\0';
    local_1a[5] = '\0';
    local_1a[6] = '\0';
    local_1a[7] = '\0';
    local_1a[8] = '\0';
    local_1a[9] = '\0';
    local_1a[0xa] = '\0';
    local_1a[0xb] = '\0';
    local_1a[0xc] = '\0';
    local_1a[0xd] = '\0';
    pcVar2 = fgets(local_1a,0xe,stdin);
    if (pcVar2 == (char *)0x0) {
      FUN_001012eb("fgets() failed.");
    }
    else {
      local_c = atoi(local_1a);
    }
  }
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    if (local_c < 0) {
      FUN_001012eb("ERROR: Array index is negative");
    }
    else {
      FUN_0010133e(*(undefined4 *)(local_48 + (long)local_c * 4));
    }
  }
  return;
}


// ===== FUN_0010129c @ 0x0010129c =====

undefined8 FUN_0010129c(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012eb("Calling bad()...");
  FUN_001011e9();
  FUN_001012eb("Finished bad()");
  return 0;
}


// ===== FUN_001012eb @ 0x001012eb =====

void FUN_001012eb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_0010130d @ 0x0010130d =====

void FUN_0010130d(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_0010133e @ 0x0010133e =====

void FUN_0010133e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_00101365 @ 0x00101365 =====

void FUN_00101365(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101390 @ 0x00101390 =====

void FUN_00101390(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013c7 @ 0x001013c7 =====

void FUN_001013c7(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013f1 @ 0x001013f1 =====

void FUN_001013f1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_0010141b @ 0x0010141b =====

void FUN_0010141b(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_00101445 @ 0x00101445 =====

void FUN_00101445(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010146f @ 0x0010146f =====

void FUN_0010146f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_001014a5 @ 0x001014a5 =====

void FUN_001014a5(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014cc @ 0x001014cc =====

void FUN_001014cc(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_001014f6 @ 0x001014f6 =====

void FUN_001014f6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_00101523 @ 0x00101523 =====

void FUN_00101523(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_00101555 @ 0x00101555 =====

void FUN_00101555(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015b7 @ 0x001015b7 =====

ulong FUN_001015b7(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_001020a0,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_00101697 @ 0x00101697 =====

ulong FUN_00101697(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_001020a8,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


// ===== FUN_00101752 @ 0x00101752 =====

undefined8 FUN_00101752(void)

{
  return 1;
}


// ===== FUN_0010175d @ 0x0010175d =====

undefined8 FUN_0010175d(void)

{
  return 0;
}


// ===== FUN_00101768 @ 0x00101768 =====

int FUN_00101768(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_00101786 @ 0x00101786 =====

void FUN_00101786(void)

{
  return;
}


// ===== FUN_0010178d @ 0x0010178d =====

void FUN_0010178d(void)

{
  return;
}


// ===== FUN_00101794 @ 0x00101794 =====

void FUN_00101794(void)

{
  return;
}


// ===== FUN_0010179b @ 0x0010179b =====

void FUN_0010179b(void)

{
  return;
}


// ===== FUN_001017a2 @ 0x001017a2 =====

void FUN_001017a2(void)

{
  return;
}


// ===== FUN_001017a9 @ 0x001017a9 =====

void FUN_001017a9(void)

{
  return;
}


// ===== FUN_001017b0 @ 0x001017b0 =====

void FUN_001017b0(void)

{
  return;
}


// ===== FUN_001017b7 @ 0x001017b7 =====

void FUN_001017b7(void)

{
  return;
}


// ===== FUN_001017be @ 0x001017be =====

void FUN_001017be(void)

{
  return;
}


// ===== FUN_001017c5 @ 0x001017c5 =====

void FUN_001017c5(void)

{
  return;
}


// ===== FUN_001017cc @ 0x001017cc =====

void FUN_001017cc(void)

{
  return;
}


// ===== FUN_001017d3 @ 0x001017d3 =====

void FUN_001017d3(void)

{
  return;
}


// ===== FUN_001017da @ 0x001017da =====

void FUN_001017da(void)

{
  return;
}


// ===== FUN_001017e1 @ 0x001017e1 =====

void FUN_001017e1(void)

{
  return;
}


// ===== FUN_001017e8 @ 0x001017e8 =====

void FUN_001017e8(void)

{
  return;
}


// ===== FUN_001017ef @ 0x001017ef =====

void FUN_001017ef(void)

{
  return;
}


// ===== FUN_001017f6 @ 0x001017f6 =====

void FUN_001017f6(void)

{
  return;
}


// ===== FUN_001017fd @ 0x001017fd =====

void FUN_001017fd(void)

{
  return;
}


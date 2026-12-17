/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE126_Buffer_Overread__malloc_char_memcpy_31
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_00101229 @ 0x00101229 =====

void FUN_00101229(void)

{
  size_t __n;
  char local_88 [99];
  undefined1 local_25;
  void *local_20;
  void *local_18;
  void *local_10;
  
  local_10 = (void *)0x0;
  local_10 = malloc(0x32);
  if (local_10 == (void *)0x0) {
                    // WARNING: Subroutine does not return
    exit(-1);
  }
  memset(local_10,0x41,0x31);
  *(undefined1 *)((long)local_10 + 0x31) = 0;
  local_18 = local_10;
  local_20 = local_10;
  memset(local_88,0x43,99);
  local_25 = 0;
  __n = strlen(local_88);
  memcpy(local_88,local_20,__n);
  local_25 = 0;
  FUN_00101333(local_88);
  free(local_20);
  return;
}


// ===== FUN_001012e4 @ 0x001012e4 =====

undefined8 FUN_001012e4(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101333("Calling bad()...");
  FUN_00101229();
  FUN_00101333("Finished bad()");
  return 0;
}


// ===== FUN_00101333 @ 0x00101333 =====

void FUN_00101333(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_00101355 @ 0x00101355 =====

void FUN_00101355(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_00101386 @ 0x00101386 =====

void FUN_00101386(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_001013ad @ 0x001013ad =====

void FUN_001013ad(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_001013d8 @ 0x001013d8 =====

void FUN_001013d8(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_0010140f @ 0x0010140f =====

void FUN_0010140f(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101439 @ 0x00101439 =====

void FUN_00101439(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101463 @ 0x00101463 =====

void FUN_00101463(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_0010148d @ 0x0010148d =====

void FUN_0010148d(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_001014b7 @ 0x001014b7 =====

void FUN_001014b7(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_001014ed @ 0x001014ed =====

void FUN_001014ed(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_00101514 @ 0x00101514 =====

void FUN_00101514(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_0010153e @ 0x0010153e =====

void FUN_0010153e(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_0010156b @ 0x0010156b =====

void FUN_0010156b(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_0010159d @ 0x0010159d =====

void FUN_0010159d(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015ff @ 0x001015ff =====

ulong FUN_001015ff(long param_1,ulong param_2,long param_3)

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


// ===== FUN_001016df @ 0x001016df =====

ulong FUN_001016df(long param_1,ulong param_2,long param_3)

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


// ===== FUN_0010179a @ 0x0010179a =====

undefined8 FUN_0010179a(void)

{
  return 1;
}


// ===== FUN_001017a5 @ 0x001017a5 =====

undefined8 FUN_001017a5(void)

{
  return 0;
}


// ===== FUN_001017b0 @ 0x001017b0 =====

int FUN_001017b0(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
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


// ===== FUN_00101837 @ 0x00101837 =====

void FUN_00101837(void)

{
  return;
}


// ===== FUN_0010183e @ 0x0010183e =====

void FUN_0010183e(void)

{
  return;
}


// ===== FUN_00101845 @ 0x00101845 =====

void FUN_00101845(void)

{
  return;
}


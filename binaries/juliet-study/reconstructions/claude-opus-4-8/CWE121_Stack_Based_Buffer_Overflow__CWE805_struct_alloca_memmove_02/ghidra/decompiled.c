// Ghidra native decompiler output
// Binary: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
// Program is a stripped x86-64 PIE ELF; Ghidra assigned FUN_<addr> names.
// Only application-defined functions are included below (CRT startup, PLT
// thunks, and external library stubs are excluded). Output preserved verbatim.

// ============================= bad() ==============================
void FUN_001011d9(void)

{
  undefined1 auStack_810 [816];
  undefined1 auStack_4e0 [408];
  undefined4 local_348 [200];
  undefined1 *local_28;
  undefined1 *local_20;
  undefined1 *local_18;
  ulong local_10;

  local_18 = auStack_4e0;
  local_20 = auStack_810;
  local_28 = local_18;
  for (local_10 = 0; local_10 < 100; local_10 = local_10 + 1) {
    local_348[local_10 * 2] = 0;
    local_348[local_10 * 2 + 1] = 0;
  }
  memmove(local_28,local_348,800);
  FUN_0010153d(local_28);
  return;
}

// ============================= main() =============================
undefined8 FUN_001012b6(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101305("Calling bad()...");
  FUN_001011d9();
  FUN_00101305("Finished bad()");
  return 0;
}

// ============================= printLine ==========================
void FUN_00101305(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

// =========================== printWLine ===========================
void FUN_00101327(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

// ========================== printIntLine ==========================
void FUN_00101358(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

// ========================= printShortLine =========================
void FUN_0010137f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

// ========================= printFloatLine =========================
void FUN_001013aa(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

// ========================= printLongLine ==========================
void FUN_001013e1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

// ======================= printLongLongLine ========================
void FUN_0010140b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

// ========================= printSizeTLine =========================
void FUN_00101435(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

// ========================= printHexCharLine =======================
void FUN_0010145f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

// ========================== printWcharLine ========================
void FUN_00101489(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

// ======================= printUnsignedLine ========================
void FUN_001014bf(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

// ========================= printHexByteLine =======================
void FUN_001014e6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

// ========================= printDoubleLine ========================
void FUN_00101510(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

// ========================= printStructLine ========================
void FUN_0010153d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

// ========================= printBytesLine =========================
void FUN_0010156f(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

// ========================= decodeHexChars =========================
ulong FUN_001015d1(long param_1,ulong param_2,long param_3)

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

// ======================== decodeHexWChars =========================
ulong FUN_001016b1(long param_1,ulong param_2,long param_3)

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

// ====================== globalReturnsTrue =========================
undefined8 FUN_0010176c(void)

{
  return 1;
}

// ====================== globalReturnsFalse ========================
undefined8 FUN_00101777(void)

{
  return 0;
}

// =================== globalReturnsTrueOrFalse =====================
int FUN_00101782(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

// =============== empty / do-nothing functions (18) ================
// FUN_001017a0, FUN_001017a7, FUN_001017ae, FUN_001017b5,
// FUN_001017bc, FUN_001017c3, FUN_001017ca, FUN_001017d1,
// FUN_001017d8, FUN_001017df, FUN_001017e6, FUN_001017ed,
// FUN_001017f4, FUN_001017fb, FUN_00101802, FUN_00101809,
// FUN_00101810, FUN_00101817
// All 18 are byte-identical (7 bytes: PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET)
// and decompile to the same body shown once below.
void FUN_001017a0(void)

{
  return;
}

void FUN_001017a7(void)

{
  return;
}

void FUN_001017ae(void)

{
  return;
}

void FUN_001017b5(void)

{
  return;
}

void FUN_001017bc(void)

{
  return;
}

void FUN_001017c3(void)

{
  return;
}

void FUN_001017ca(void)

{
  return;
}

void FUN_001017d1(void)

{
  return;
}

void FUN_001017d8(void)

{
  return;
}

void FUN_001017df(void)

{
  return;
}

void FUN_001017e6(void)

{
  return;
}

void FUN_001017ed(void)

{
  return;
}

void FUN_001017f4(void)

{
  return;
}

void FUN_001017fb(void)

{
  return;
}

void FUN_00101802(void)

{
  return;
}

void FUN_00101809(void)

{
  return;
}

void FUN_00101810(void)

{
  return;
}

void FUN_00101817(void)

{
  return;
}

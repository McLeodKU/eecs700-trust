/*
 * Ghidra native decompiler output (verbatim).
 * Test: CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
 * Binary: ELF 64-bit LSB PIE, x86-64, little-endian, stripped, gcc.
 * Only application-defined functions are included (CRT/thunks excluded).
 * Names/addresses are Ghidra's auto-generated FUN_<addr> labels (binary is stripped).
 */

/* ===== FUN_001011e9  (bad) ===== */

void FUN_001011e9(void)

{
  char *pcVar1;
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  char local_1e [14];
  int local_10;
  int local_c;

  local_c = -1;
  local_1e[0] = '\0';
  local_1e[1] = '\0';
  local_1e[2] = '\0';
  local_1e[3] = '\0';
  local_1e[4] = '\0';
  local_1e[5] = '\0';
  local_1e[6] = '\0';
  local_1e[7] = '\0';
  local_1e[8] = '\0';
  local_1e[9] = '\0';
  local_1e[10] = '\0';
  local_1e[0xb] = '\0';
  local_1e[0xc] = '\0';
  local_1e[0xd] = '\0';
  pcVar1 = fgets(local_1e,0xe,stdin);
  if (pcVar1 == (char *)0x0) {
    FUN_00101303("fgets() failed.");
  }
  else {
    local_c = atoi(local_1e);
  }
  local_48 = (undefined1  [16])0x0;
  local_38 = (undefined1  [16])0x0;
  local_28 = 0;
  if (local_c < 0) {
    FUN_00101303("ERROR: Array index is negative.");
  }
  else {
    *(undefined4 *)(local_48 + (long)local_c * 4) = 1;
    for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
      FUN_00101356(*(undefined4 *)(local_48 + (long)local_10 * 4));
    }
  }
  return;
}

/* ===== FUN_001012b4  (main) ===== */

undefined8 FUN_001012b4(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101303("Calling bad()...");
  FUN_001011e9();
  FUN_00101303("Finished bad()");
  return 0;
}

/* ===== FUN_00101303  (printLine) ===== */

void FUN_00101303(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ===== FUN_00101325  (printWLine) ===== */

void FUN_00101325(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ===== FUN_00101356  (printIntLine) ===== */

void FUN_00101356(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010137d  (printShortLine) ===== */

void FUN_0010137d(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_001013a8  (printFloatLine) ===== */

void FUN_001013a8(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ===== FUN_001013df  (printLongLine) ===== */

void FUN_001013df(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101409  (printLongLongLine) ===== */

void FUN_00101409(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101433  (printSizeTLine) ===== */

void FUN_00101433(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ===== FUN_0010145d  (printHexCharLine) ===== */

void FUN_0010145d(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_00101487  (printWcharLine) ===== */

void FUN_00101487(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ===== FUN_001014bd  (printUnsignedLine) ===== */

void FUN_001014bd(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ===== FUN_001014e4  (printHexUnsignedCharLine) ===== */

void FUN_001014e4(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010150e  (printDoubleLine) ===== */

void FUN_0010150e(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ===== FUN_0010153b  (printStructLine) ===== */

void FUN_0010153b(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ===== FUN_0010156d  (printBytesLine) ===== */

void FUN_0010156d(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ===== FUN_001015cf  (decodeHexChars) ===== */

ulong FUN_001015cf(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_001020a8,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* ===== FUN_001016af  (decodeHexWChars) ===== */

ulong FUN_001016af(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_001020b0,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* ===== FUN_0010176a  (globalReturnsTrue) ===== */

undefined8 FUN_0010176a(void)

{
  return 1;
}

/* ===== FUN_00101775  (globalReturnsFalse) ===== */

undefined8 FUN_00101775(void)

{
  return 0;
}

/* ===== FUN_00101780  (globalReturnsTrueOrFalse) ===== */

int FUN_00101780(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ===== Empty/trivial application stubs (no body recovered beyond return) ===== */

void FUN_0010179e(void) { return; }
void FUN_001017a5(void) { return; }
void FUN_001017ac(void) { return; }
void FUN_001017b3(void) { return; }
void FUN_001017ba(void) { return; }
void FUN_001017c1(void) { return; }
void FUN_001017c8(void) { return; }
void FUN_001017cf(void) { return; }
void FUN_001017d6(void) { return; }
void FUN_001017dd(void) { return; }
void FUN_001017e4(void) { return; }
void FUN_001017eb(void) { return; }
void FUN_001017f2(void) { return; }
void FUN_001017f9(void) { return; }
void FUN_00101800(void) { return; }
void FUN_00101807(void) { return; }
void FUN_0010180e(void) { return; }
void FUN_00101815(void) { return; }

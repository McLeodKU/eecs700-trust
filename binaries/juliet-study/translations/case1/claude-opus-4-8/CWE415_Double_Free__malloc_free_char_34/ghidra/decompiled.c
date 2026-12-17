/*
 * Ghidra native decompiler output (C-like) for application-defined functions.
 * Binary: CWE415_Double_Free__malloc_free_char_34  (x86:LE:64, gcc, stripped)
 * Output preserved exactly as returned by GhidraMCP. Names/vars NOT renamed.
 *
 * Application-defined functions only. CRT/runtime scaffolding (_start/entry,
 * _DT_INIT, _INIT_0, _FINI_0, _DT_FINI, deregister/register_tm_clones, PLT
 * stub FUN_00101020) and library thunks (malloc, free, printf, ...) are omitted.
 *
 * Referenced data constants:
 *   DAT_0010206c = "%02x"     (narrow sscanf format, used by FUN_0010156e)
 *   DAT_00102074 = L"%02x"    (wide swscanf format, used by FUN_0010164e)
 */

/* ---- FUN_001011f9 : bad() -- the double free ---- */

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

/* ---- FUN_00101253 : main() ---- */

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

/* ---- FUN_001012a2 : printLine ---- */

void FUN_001012a2(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ---- FUN_001012c4 : printWLine ---- */

void FUN_001012c4(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ---- FUN_001012f5 : printIntLine ---- */

void FUN_001012f5(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ---- FUN_0010131c : printShortLine ---- */

void FUN_0010131c(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ---- FUN_00101347 : printFloatLine ---- */

void FUN_00101347(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ---- FUN_0010137e : printLongLine ---- */

void FUN_0010137e(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ---- FUN_001013a8 : printLongLongLine ---- */

void FUN_001013a8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ---- FUN_001013d2 : printSizeTLine ---- */

void FUN_001013d2(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ---- FUN_001013fc : printHexCharLine ---- */

void FUN_001013fc(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ---- FUN_00101426 : printWcharLine ---- */

void FUN_00101426(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ---- FUN_0010145c : printUnsignedLine ---- */

void FUN_0010145c(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ---- FUN_00101483 : printHexUnsignedCharLine ---- */

void FUN_00101483(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ---- FUN_001014ad : printDoubleLine ---- */

void FUN_001014ad(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ---- FUN_001014da : printStructLine ---- */

void FUN_001014da(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ---- FUN_0010150c : printBytesLine ---- */

void FUN_0010150c(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ---- FUN_0010156e : decodeHexChars ---- */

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

/* ---- FUN_0010164e : decodeHexWChars ---- */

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

/* ---- FUN_00101709 : globalReturnsTrue ---- */

undefined8 FUN_00101709(void)

{
  return 1;
}

/* ---- FUN_00101714 : globalReturnsFalse ---- */

undefined8 FUN_00101714(void)

{
  return 0;
}

/* ---- FUN_0010171f : globalReturnsTrueOrFalse ---- */

int FUN_0010171f(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ----------------------------------------------------------------------
 * FUN_0010173d .. FUN_001017b4 : 18 empty functions (7 bytes each:
 * push rbp; mov rbp,rsp; nop; pop rbp; ret). No observable behavior, no
 * reachable callers. Each decompiles identically:
 *
 *   void FUN_XXXXXXXX(void) { return; }
 *
 * Addresses: 0010173d 00101744 0010174b 00101752 00101759 00101760
 *            00101767 0010176e 00101775 0010177c 00101783 0010178a
 *            00101791 00101798 0010179f 001017a6 001017ad 001017b4
 * ---------------------------------------------------------------------- */

void FUN_0010173d(void) { return; }
void FUN_00101744(void) { return; }
void FUN_0010174b(void) { return; }
void FUN_00101752(void) { return; }
void FUN_00101759(void) { return; }
void FUN_00101760(void) { return; }
void FUN_00101767(void) { return; }
void FUN_0010176e(void) { return; }
void FUN_00101775(void) { return; }
void FUN_0010177c(void) { return; }
void FUN_00101783(void) { return; }
void FUN_0010178a(void) { return; }
void FUN_00101791(void) { return; }
void FUN_00101798(void) { return; }
void FUN_0010179f(void) { return; }
void FUN_001017a6(void) { return; }
void FUN_001017ad(void) { return; }
void FUN_001017b4(void) { return; }

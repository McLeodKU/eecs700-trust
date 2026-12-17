/*
 * Ghidra native decompiler output (verbatim) for application-defined functions.
 * Binary: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
 * Ghidra/GhidraMCP server version: 7.0.0
 * Architecture: x86:LE:64 (little-endian), compiler spec: gcc
 *
 * Runtime/compiler-generated functions NOT included below (not application-defined):
 *   _DT_INIT (00101000), FUN_00101020 (PLT-0 stub), entry/_start (00101100),
 *   FUN_00101130 (deregister_tm_clones), FUN_00101160 (register_tm_clones),
 *   _FINI_0 (001011a0), _INIT_0 (001011e0), _DT_FINI (0010182c), and all PLT thunks.
 *
 * Program entry chain (for reference, from `entry`/_start at 00101100):
 *   __libc_start_main(FUN_001012c1, ...)   => FUN_001012c1 is main().
 *
 * Referenced format-string data:
 *   DAT_0010206c = "%02x"           (narrow, used by FUN_001015dc / sscanf)
 *   DAT_00102074 = L"%02x"          (wide,   used by FUN_001016bc / swscanf)
 */

/* ===== FUN_001012c1  (main) ===== */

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

/* ===== FUN_001011e9  (bad) ===== */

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

/* ===== FUN_00101310  (printLine, char*) ===== */

void FUN_00101310(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ===== FUN_00101332  (printWLine, wchar_t*) ===== */

void FUN_00101332(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ===== FUN_00101363  (printIntLine) ===== */

void FUN_00101363(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010138a  (printShortLine) ===== */

void FUN_0010138a(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_001013b5  (printFloatLine) ===== */

void FUN_001013b5(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ===== FUN_001013ec  (printLongLine) ===== */

void FUN_001013ec(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101416  (printLongLongLine) ===== */

void FUN_00101416(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101440  (printSizeTLine) ===== */

void FUN_00101440(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ===== FUN_0010146a  (printHexCharLine) ===== */

void FUN_0010146a(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_00101494  (printWcharLine) ===== */

void FUN_00101494(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ===== FUN_001014ca  (printUnsignedLine) ===== */

void FUN_001014ca(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ===== FUN_001014f1  (printHexByteLine) ===== */

void FUN_001014f1(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010151b  (printDoubleLine) ===== */

void FUN_0010151b(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ===== FUN_00101548  (printStructLine) ===== */

void FUN_00101548(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ===== FUN_0010157a  (printBytes) ===== */

void FUN_0010157a(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ===== FUN_001015dc  (decodeHexChars) ===== */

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

/* ===== FUN_001016bc  (decodeHexWChars) ===== */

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

/* ===== FUN_00101777  (globalReturnsTrue) ===== */

undefined8 FUN_00101777(void)

{
  return 1;
}

/* ===== FUN_00101782  (globalReturnsFalse) ===== */

undefined8 FUN_00101782(void)

{
  return 0;
}

/* ===== FUN_0010178d  (globalReturnsTrueOrFalse) ===== */

int FUN_0010178d(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/*
 * ===== Empty no-op stubs (18) =====
 * FUN_001017ab, FUN_001017b2, FUN_001017b9, FUN_001017c0, FUN_001017c7,
 * FUN_001017ce, FUN_001017d5, FUN_001017dc, FUN_001017e3, FUN_001017ea,
 * FUN_001017f1, FUN_001017f8, FUN_001017ff, FUN_00101806, FUN_0010180d,
 * FUN_00101814, FUN_0010181b, FUN_00101822
 * Each decompiles identically to:
 *
 *   void FUN_00101XXX(void)
 *   {
 *     return;
 *   }
 *
 * They have no observable behavior and are not reachable from main()/bad().
 */

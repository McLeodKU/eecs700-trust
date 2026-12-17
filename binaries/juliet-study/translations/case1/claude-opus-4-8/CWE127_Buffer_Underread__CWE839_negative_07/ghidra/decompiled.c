// Ghidra native decompiler output for application-defined functions of
// CWE127_Buffer_Underread__CWE839_negative_07 (stripped x86-64 ELF).
// Output preserved exactly as returned by GhidraMCP. Function/variable names
// are Ghidra's auto-generated names (FUN_*, DAT_*); nothing has been renamed,
// simplified, or corrected.
//
// Application-defined functions: 22 (all decompiled successfully).
//   FUN_001011c9 = bad()                 FUN_00101230 = main()
//   FUN_0010127f .. FUN_0010162b         = std_testcase_io / decode helpers
//   FUN_001016e6/f1/fc                   = globalReturnsTrue/False/TrueOrFalse
// Compiler-runtime functions (_DT_INIT, entry, _FINI_0, _INIT_0, _DT_FINI,
// FUN_00101020, FUN_00101110, FUN_00101140) and the trailing no-op 7-byte
// functions (0x0010171a..0x00101791, disassembly/alignment artifacts) are NOT
// application-defined and are excluded.

// ---------------------------------------------------------------------------
// FUN_001011c9  @ 001011c9   -- bad()
// ---------------------------------------------------------------------------

// WARNING: Removing unreachable block (ram,0x0010121e)

void FUN_001011c9(void)

{
  undefined4 uStack_4c;

  if (DAT_00104060 == 5) {
    FUN_001012d2(uStack_4c);
  }
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101230  @ 00101230   -- main()
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// FUN_0010127f  @ 0010127f   -- printLine(char*)
// ---------------------------------------------------------------------------

void FUN_0010127f(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

// ---------------------------------------------------------------------------
// FUN_001012a1  @ 001012a1   -- printWLine(wchar_t*)
// ---------------------------------------------------------------------------

void FUN_001012a1(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

// ---------------------------------------------------------------------------
// FUN_001012d2  @ 001012d2   -- printIntLine(int)
// ---------------------------------------------------------------------------

void FUN_001012d2(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_001012f9  @ 001012f9   -- printShortLine(short)
// ---------------------------------------------------------------------------

void FUN_001012f9(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101324  @ 00101324   -- printFloatLine(float)
// ---------------------------------------------------------------------------

void FUN_00101324(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_0010135b  @ 0010135b   -- printLongLine(long)
// ---------------------------------------------------------------------------

void FUN_0010135b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101385  @ 00101385   -- printLongLongLine(long long)
// ---------------------------------------------------------------------------

void FUN_00101385(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_001013af  @ 001013af   -- printSizeTLine(size_t)
// ---------------------------------------------------------------------------

void FUN_001013af(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_001013d9  @ 001013d9   -- printHexCharLine(char)
// ---------------------------------------------------------------------------

void FUN_001013d9(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101403  @ 00101403   -- printWcharLine(wchar_t)
// ---------------------------------------------------------------------------

void FUN_00101403(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101439  @ 00101439   -- printUnsignedLine(unsigned)
// ---------------------------------------------------------------------------

void FUN_00101439(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_00101460  @ 00101460   -- printHexUnsignedCharLine(unsigned char)
// ---------------------------------------------------------------------------

void FUN_00101460(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_0010148a  @ 0010148a   -- printDoubleLine(double)
// ---------------------------------------------------------------------------

void FUN_0010148a(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

// ---------------------------------------------------------------------------
// FUN_001014b7  @ 001014b7   -- printStructLine(twoIntsStruct*)
// ---------------------------------------------------------------------------

void FUN_001014b7(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

// ---------------------------------------------------------------------------
// FUN_001014e9  @ 001014e9   -- printBytesLine(void*, size_t)
// ---------------------------------------------------------------------------

void FUN_001014e9(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

// ---------------------------------------------------------------------------
// FUN_0010154b  @ 0010154b   -- decodeHexChars(char*, size_t, char*)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// FUN_0010162b  @ 0010162b   -- decodeHexWChars(char*, size_t, wchar_t*)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// FUN_001016e6  @ 001016e6   -- globalReturnsTrue()
// ---------------------------------------------------------------------------

undefined8 FUN_001016e6(void)

{
  return 1;
}

// ---------------------------------------------------------------------------
// FUN_001016f1  @ 001016f1   -- globalReturnsFalse()
// ---------------------------------------------------------------------------

undefined8 FUN_001016f1(void)

{
  return 0;
}

// ---------------------------------------------------------------------------
// FUN_001016fc  @ 001016fc   -- globalReturnsTrueOrFalse()
// ---------------------------------------------------------------------------

int FUN_001016fc(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

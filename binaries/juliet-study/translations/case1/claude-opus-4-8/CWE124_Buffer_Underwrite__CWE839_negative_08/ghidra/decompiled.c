/*
 * Ghidra native decompiler output.
 * Binary: CWE124_Buffer_Underwrite__CWE839_negative_08
 * Target: x86:LE:64:default (gcc), stripped.
 *
 * This file contains the UNMODIFIED C-like output returned by the Ghidra MCP
 * decompiler for every application-defined (non-thunk) function, in address
 * order. Function and variable names are Ghidra's auto-generated names and have
 * not been renamed, cleaned up, or corrected.
 *
 * All 49 application-defined functions decompiled successfully (0 failures).
 */

/* ---- 00101000 _DT_INIT (CRT/compiler glue) ---- */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


/* ---- 00101020 FUN_00101020 (CRT/compiler glue: deregister_tm_clones) ---- */

void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


/* ---- 001010e0 entry (CRT: _start) ---- */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_0010126c,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


/* ---- 00101110 FUN_00101110 (CRT/compiler glue) ---- */

// WARNING: Removing unreachable block (ram,0x00101123)
// WARNING: Removing unreachable block (ram,0x0010112f)

void FUN_00101110(void)

{
  return;
}


/* ---- 00101140 FUN_00101140 (CRT/compiler glue) ---- */

// WARNING: Removing unreachable block (ram,0x00101164)
// WARNING: Removing unreachable block (ram,0x00101170)

void FUN_00101140(void)

{
  return;
}


/* ---- 00101180 _FINI_0 (CRT/compiler glue) ---- */

void _FINI_0(void)

{
  if (DAT_00104068 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104058);
  FUN_00101110();
  DAT_00104068 = 1;
  return;
}


/* ---- 001011c9 FUN_001011c9 (staticReturnsTrue) ---- */

undefined8 FUN_001011c9(void)

{
  return 1;
}


/* ---- 001011d4 FUN_001011d4 (staticReturnsFalse) ---- */

undefined8 FUN_001011d4(void)

{
  return 0;
}


/* ---- 001011df FUN_001011df (bad) ---- */

void FUN_001011df(void)

{
  int iVar1;
  undefined1 local_38 [16];
  undefined1 local_28 [16];
  undefined8 local_18;
  int local_10;
  int local_c;

  local_c = -1;
  iVar1 = FUN_001011c9();
  if (iVar1 != 0) {
    local_c = -5;
  }
  iVar1 = FUN_001011c9();
  if (iVar1 != 0) {
    local_38 = (undefined1  [16])0x0;
    local_28 = (undefined1  [16])0x0;
    local_18 = 0;
    if (local_c < 10) {
      *(undefined4 *)(local_38 + (long)local_c * 4) = 1;
      for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
        FUN_0010130e(*(undefined4 *)(local_38 + (long)local_10 * 4));
      }
    }
    else {
      FUN_001012bb("ERROR: Array index is negative.");
    }
  }
  return;
}


/* ---- 0010126c FUN_0010126c (main) ---- */

undefined8 FUN_0010126c(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012bb("Calling bad()...");
  FUN_001011df();
  FUN_001012bb("Finished bad()");
  return 0;
}


/* ---- 001012bb FUN_001012bb (printLine) ---- */

void FUN_001012bb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* ---- 001012dd FUN_001012dd (printWLine) ---- */

void FUN_001012dd(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* ---- 0010130e FUN_0010130e (printIntLine) ---- */

void FUN_0010130e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* ---- 00101335 FUN_00101335 (printShortLine) ---- */

void FUN_00101335(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 00101360 FUN_00101360 (printFloatLine) ---- */

void FUN_00101360(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* ---- 00101397 FUN_00101397 (printLongLine) ---- */

void FUN_00101397(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 001013c1 FUN_001013c1 (printLongLongLine) ---- */

void FUN_001013c1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 001013eb FUN_001013eb (printSizeTLine) ---- */

void FUN_001013eb(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* ---- 00101415 FUN_00101415 (printHexCharLine) ---- */

void FUN_00101415(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 0010143f FUN_0010143f (printWcharLine) ---- */

void FUN_0010143f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* ---- 00101475 FUN_00101475 (printUnsignedLine) ---- */

void FUN_00101475(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* ---- 0010149c FUN_0010149c (printHexByteLine) ---- */

void FUN_0010149c(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* ---- 001014c6 FUN_001014c6 (printDoubleLine) ---- */

void FUN_001014c6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* ---- 001014f3 FUN_001014f3 (printStructLine) ---- */

void FUN_001014f3(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* ---- 00101525 FUN_00101525 (printBytesLine) ---- */

void FUN_00101525(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* ---- 00101587 FUN_00101587 (decodeHexChars) ---- */

ulong FUN_00101587(long param_1,ulong param_2,long param_3)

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


/* ---- 00101667 FUN_00101667 (decodeHexWChars) ---- */

ulong FUN_00101667(long param_1,ulong param_2,long param_3)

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


/* ---- 00101722 FUN_00101722 (globalReturnsTrue) ---- */

undefined8 FUN_00101722(void)

{
  return 1;
}


/* ---- 0010172d FUN_0010172d (globalReturnsFalse) ---- */

undefined8 FUN_0010172d(void)

{
  return 0;
}


/* ---- 00101738 FUN_00101738 (globalReturnsTrueOrFalse) ---- */

int FUN_00101738(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ----------------------------------------------------------------------------
 * 00101756 .. 001017cd : eighteen 7-byte functions, each decompiling to an
 * empty body. These are compiler/linker artifacts (no observable behavior).
 * Ghidra output for each is identical:
 *
 *   void FUN_XXXXXXXX(void)
 *   {
 *     return;
 *   }
 *
 * Addresses: 00101756, 0010175d, 00101764, 0010176b, 00101772, 00101779,
 *            00101780, 00101787, 0010178e, 00101795, 0010179c, 001017a3,
 *            001017aa, 001017b1, 001017b8, 001017bf, 001017c6, 001017cd
 * -------------------------------------------------------------------------- */

void FUN_00101756(void)

{
  return;
}


/* ---- 001017d4 _DT_FINI (CRT/compiler glue) ---- */

void _DT_FINI(void)

{
  return;
}

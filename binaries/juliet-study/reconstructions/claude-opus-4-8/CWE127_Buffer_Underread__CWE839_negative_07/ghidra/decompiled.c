/*
 * Ghidra native decompiler output
 * Test identifier: CWE127_Buffer_Underread__CWE839_negative_07
 * Binary: /binaries/juliet-study/bin/CWE127_Buffer_Underread__CWE839_negative_07
 * Ghidra version: 12.1.3
 * Architecture: x86:LE:64:default (ELF shared object / PIE, gcc)
 *
 * Contents: every application-defined (non-thunk, non-external) function.
 * Output preserved exactly as returned by the Ghidra decompiler, including
 * WARNING comments. Function/variable names are Ghidra's (binary is stripped).
 * Library PLT thunks (puts, printf, srand, time, wprintf, rand,
 * __isoc99_sscanf, __isoc99_swscanf, iswxdigit, __ctype_b_loc, __cxa_finalize,
 * __libc_start_main, __gmon_start__, _ITM_*) are omitted.
 */

/* ===== 00101000  _DT_INIT ===== */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


/* ===== 00101020  FUN_00101020 ===== */

void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


/* ===== 001010e0  entry ===== */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_00101230,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


/* ===== 00101110  FUN_00101110 ===== */

// WARNING: Removing unreachable block (ram,0x00101123)
// WARNING: Removing unreachable block (ram,0x0010112f)

void FUN_00101110(void)

{
  return;
}


/* ===== 00101140  FUN_00101140 ===== */

// WARNING: Removing unreachable block (ram,0x00101164)
// WARNING: Removing unreachable block (ram,0x00101170)

void FUN_00101140(void)

{
  return;
}


/* ===== 00101180  _FINI_0 ===== */

void _FINI_0(void)

{
  if (DAT_00104070 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104058);
  FUN_00101110();
  DAT_00104070 = 1;
  return;
}


/* ===== 001011c0  _INIT_0 ===== */

void _INIT_0(void)

{
  FUN_00101140();
  return;
}


/* ===== 001011c9  FUN_001011c9  (bad) ===== */

// WARNING: Removing unreachable block (ram,0x0010121e)

void FUN_001011c9(void)

{
  undefined4 uStack_4c;

  if (DAT_00104060 == 5) {
    FUN_001012d2(uStack_4c);
  }
  return;
}


/* ===== 00101230  FUN_00101230  (main) ===== */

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


/* ===== 0010127f  FUN_0010127f  (printLine) ===== */

void FUN_0010127f(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* ===== 001012a1  FUN_001012a1  (printWLine) ===== */

void FUN_001012a1(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* ===== 001012d2  FUN_001012d2  (printIntLine) ===== */

void FUN_001012d2(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* ===== 001012f9  FUN_001012f9  (printShortLine) ===== */

void FUN_001012f9(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* ===== 00101324  FUN_00101324  (printFloatLine) ===== */

void FUN_00101324(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* ===== 0010135b  FUN_0010135b  (printLongLine) ===== */

void FUN_0010135b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ===== 00101385  FUN_00101385  (printLongLongLine) ===== */

void FUN_00101385(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ===== 001013af  FUN_001013af  (printSizeTLine) ===== */

void FUN_001013af(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* ===== 001013d9  FUN_001013d9  (printHexCharLine) ===== */

void FUN_001013d9(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* ===== 00101403  FUN_00101403  (printWcharLine) ===== */

void FUN_00101403(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* ===== 00101439  FUN_00101439  (printUnsignedLine) ===== */

void FUN_00101439(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* ===== 00101460  FUN_00101460  (printHexByteLine) ===== */

void FUN_00101460(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* ===== 0010148a  FUN_0010148a  (printDoubleLine) ===== */

void FUN_0010148a(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* ===== 001014b7  FUN_001014b7  (printStructLine) ===== */

void FUN_001014b7(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* ===== 001014e9  FUN_001014e9  (printBytes) ===== */

void FUN_001014e9(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* ===== 0010154b  FUN_0010154b  (decodeHexChars) ===== */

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


/* ===== 0010162b  FUN_0010162b  (decodeHexWChars) ===== */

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


/* ===== 001016e6  FUN_001016e6  (globalReturnsTrue) ===== */

undefined8 FUN_001016e6(void)

{
  return 1;
}


/* ===== 001016f1  FUN_001016f1  (globalReturnsFalse) ===== */

undefined8 FUN_001016f1(void)

{
  return 0;
}


/* ===== 001016fc  FUN_001016fc  (globalReturnsTrueOrFalse) ===== */

int FUN_001016fc(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ===== 00101798  _DT_FINI ===== */

void _DT_FINI(void)

{
  return;
}


/*
 * ===== Trivial no-op functions 0010171a .. 00101791 =====
 * 18 functions, 7 bytes each, each decompiling to an empty body.
 * They carry only .eh_frame FDE (INDIRECTION) and data xrefs, no callers.
 * They appear identical; representative output shown, then enumerated.
 */

void FUN_0010171a(void) { return; }
void FUN_00101721(void) { return; }
void FUN_00101728(void) { return; }
void FUN_0010172f(void) { return; }
void FUN_00101736(void) { return; }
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

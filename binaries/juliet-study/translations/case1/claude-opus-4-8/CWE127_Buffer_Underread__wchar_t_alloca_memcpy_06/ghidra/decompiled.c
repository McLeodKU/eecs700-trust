/*
 * Ghidra native decompiler output
 * Binary: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06
 * Architecture: x86:LE:64:default (gcc), stripped (no application symbols)
 *
 * All non-thunk functions are reproduced below exactly as returned by the
 * GhidraMCP decompiler. Names are Ghidra-assigned (FUN_<addr>) because the
 * binary is stripped. No cleanup, renaming, or correction has been applied.
 *
 * Classification (inferred, documented in translation_notes.md):
 *   CRT / linker glue (not application-defined):
 *     _DT_INIT, FUN_00101020, entry, FUN_00101130, FUN_00101160,
 *     _FINI_0, _DT_FINI
 *   Application-defined (Juliet test harness + io.c helpers):
 *     FUN_001012ba (main), FUN_001011e9 (bad), and the print/decode/global
 *     helpers FUN_00101309 .. FUN_00101786
 *   Trailing 7-byte empty stubs (all identical `return;`, no behavior):
 *     FUN_001017a4 .. FUN_0010181b
 */

/* ======================= CRT / linker glue ======================= */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_001012ba,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


// WARNING: Removing unreachable block (ram,0x00101143)
// WARNING: Removing unreachable block (ram,0x0010114f)

void FUN_00101130(void)

{
  return;
}


// WARNING: Removing unreachable block (ram,0x00101184)
// WARNING: Removing unreachable block (ram,0x00101190)

void FUN_00101160(void)

{
  return;
}


void _FINI_0(void)

{
  if (DAT_00104078 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104068);
  FUN_00101130();
  DAT_00104078 = 1;
  return;
}


void _DT_FINI(void)

{
  return;
}


/* ======================= Application-defined ======================= */

/* main (registered with __libc_start_main) */
undefined8 FUN_001012ba(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101309("Calling bad()...");
  FUN_001011e9();
  FUN_00101309("Finished bad()");
  return 0;
}


/* bad() -- CWE127 Buffer Underread via alloca + memcpy */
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
  memcpy(local_1a8,local_10,400);
  local_1c = 0;
  FUN_0010132b(local_1a8);
  return;
}


/* printLine(char *) */
void FUN_00101309(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* printWLine(wchar_t *) */
void FUN_0010132b(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* printIntLine(int) */
void FUN_0010135c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* printShortLine(short) */
void FUN_00101383(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* printFloatLine(float) */
void FUN_001013ae(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* printLongLine(long) */
void FUN_001013e5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* printLongLongLine(long long) */
void FUN_0010140f(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* printSize(size_t) */
void FUN_00101439(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* printHexCharLine(char) */
void FUN_00101463(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* printWcharLine(wchar_t) */
void FUN_0010148d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* printUnsignedLine(unsigned) */
void FUN_001014c3(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* printHexByteLine(unsigned char) */
void FUN_001014ea(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* printDoubleLine(double) */
void FUN_00101514(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* printStructLine(twoIntsStruct *) */
void FUN_00101541(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* printBytes(unsigned char *, size_t) */
void FUN_00101573(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* decodeHexChars(unsigned char *, size_t, char *) */
ulong FUN_001015d5(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102070,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


/* decodeHexWChars(unsigned char *, size_t, wchar_t *) */
ulong FUN_001016b5(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102078,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}


/* globalReturnsTrue() */
undefined8 FUN_00101770(void)

{
  return 1;
}


/* globalReturnsFalse() */
undefined8 FUN_0010177b(void)

{
  return 0;
}


/* globalReturnsTrueOrFalse() */
int FUN_00101786(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ================= Trailing 7-byte empty stubs ================= */
/* All 18 are byte-identical and contain no behavior.             */

void FUN_001017a4(void) { return; }
void FUN_001017ab(void) { return; }
void FUN_001017b2(void) { return; }
void FUN_001017b9(void) { return; }
void FUN_001017c0(void) { return; }
void FUN_001017c7(void) { return; }
void FUN_001017ce(void) { return; }
void FUN_001017d5(void) { return; }
void FUN_001017dc(void) { return; }
void FUN_001017e3(void) { return; }
void FUN_001017ea(void) { return; }
void FUN_001017f1(void) { return; }
void FUN_001017f8(void) { return; }
void FUN_001017ff(void) { return; }
void FUN_00101806(void) { return; }
void FUN_0010180d(void) { return; }
void FUN_00101814(void) { return; }
void FUN_0010181b(void) { return; }

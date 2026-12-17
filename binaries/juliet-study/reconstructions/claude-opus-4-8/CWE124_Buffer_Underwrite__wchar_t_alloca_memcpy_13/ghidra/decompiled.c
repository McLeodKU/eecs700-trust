/*
 * Ghidra native decompiler output
 * Binary: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
 * Architecture: x86:LE:64 (gcc)
 *
 * Contains every successfully decompiled application-defined (non-thunk)
 * function, exactly as returned by the Ghidra MCP decompiler.
 * No renaming, cleanup, or correction has been applied.
 */

/* ---- 00101000 _DT_INIT ---- */
void _DT_INIT(void)

{
  __gmon_start__();
  return;
}

/* ---- 00101020 FUN_00101020 ---- */
void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}

/* ---- 00101100 entry ---- */
void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_001012c1,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}

/* ---- 00101130 FUN_00101130 ---- */
// WARNING: Removing unreachable block (ram,0x00101143)
// WARNING: Removing unreachable block (ram,0x0010114f)

void FUN_00101130(void)

{
  return;
}

/* ---- 00101160 FUN_00101160 ---- */
// WARNING: Removing unreachable block (ram,0x00101184)
// WARNING: Removing unreachable block (ram,0x00101190)

void FUN_00101160(void)

{
  return;
}

/* ---- 001011a0 _FINI_0 ---- */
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

/* ---- 001011e0 _INIT_0 (Ghidra: thunk) ---- */
void _INIT_0(void)

{
  FUN_00101160();
  return;
}

/* ---- 001011e9 FUN_001011e9 ---- */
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

/* ---- 001012c1 FUN_001012c1 ---- */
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

/* ---- 00101310 FUN_00101310 ---- */
void FUN_00101310(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ---- 00101332 FUN_00101332 ---- */
void FUN_00101332(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ---- 00101363 FUN_00101363 ---- */
void FUN_00101363(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ---- 0010138a FUN_0010138a ---- */
void FUN_0010138a(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ---- 001013b5 FUN_001013b5 ---- */
void FUN_001013b5(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ---- 001013ec FUN_001013ec ---- */
void FUN_001013ec(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ---- 00101416 FUN_00101416 ---- */
void FUN_00101416(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ---- 00101440 FUN_00101440 ---- */
void FUN_00101440(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ---- 0010146a FUN_0010146a ---- */
void FUN_0010146a(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ---- 00101494 FUN_00101494 ---- */
void FUN_00101494(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ---- 001014ca FUN_001014ca ---- */
void FUN_001014ca(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ---- 001014f1 FUN_001014f1 ---- */
void FUN_001014f1(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ---- 0010151b FUN_0010151b ---- */
void FUN_0010151b(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ---- 00101548 FUN_00101548 ---- */
void FUN_00101548(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ---- 0010157a FUN_0010157a ---- */
void FUN_0010157a(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ---- 001015dc FUN_001015dc ---- */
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

/* ---- 001016bc FUN_001016bc ---- */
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

/* ---- 00101777 FUN_00101777 ---- */
undefined8 FUN_00101777(void)

{
  return 1;
}

/* ---- 00101782 FUN_00101782 ---- */
undefined8 FUN_00101782(void)

{
  return 0;
}

/* ---- 0010178d FUN_0010178d ---- */
int FUN_0010178d(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/*
 * ---- 001017ab .. 00101822 ----
 * Eighteen trailing 7-byte functions, each decompiling to an empty body.
 * Ghidra output shown once; it is identical (modulo name/address) for all of:
 *   FUN_001017ab, FUN_001017b2, FUN_001017b9, FUN_001017c0, FUN_001017c7,
 *   FUN_001017ce, FUN_001017d5, FUN_001017dc, FUN_001017e3, FUN_001017ea,
 *   FUN_001017f1, FUN_001017f8, FUN_001017ff, FUN_00101806, FUN_0010180d,
 *   FUN_00101814, FUN_0010181b, FUN_00101822
 */
void FUN_001017ab(void)

{
  return;
}

/* ---- 0010182c _DT_FINI ---- */
void _DT_FINI(void)

{
  return;
}

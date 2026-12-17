/*
 * Ghidra native decompiler output
 * Program: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06
 * Ghidra version: 7.0.0 (ghidra-mcp-headless)
 * Language: x86:LE:64:default   Compiler: gcc
 *
 * This file contains the UNMODIFIED Ghidra decompiler output for every
 * application-defined function. Function and variable names are left exactly
 * as produced by Ghidra (binary is stripped; names are FUN_<addr> / auto).
 * CRT/compiler-generated scaffolding (_start, frame_dummy, __do_global_dtors_aux,
 * register/deregister_tm_clones, _DT_INIT, _DT_FINI, PLT stub FUN_00101020)
 * and library thunks are not included here.
 */

/* ---- 0x001011e9 (vulnerable function, "bad") ---- */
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


/* ---- 0x001012ba (program driver, "main") ---- */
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


/* ---- 0x00101309 ---- */
void FUN_00101309(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* ---- 0x0010132b ---- */
void FUN_0010132b(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* ---- 0x0010135c ---- */
void FUN_0010135c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* ---- 0x00101383 ---- */
void FUN_00101383(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 0x001013ae ---- */
void FUN_001013ae(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* ---- 0x001013e5 ---- */
void FUN_001013e5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 0x0010140f ---- */
void FUN_0010140f(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 0x00101439 ---- */
void FUN_00101439(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* ---- 0x00101463 ---- */
void FUN_00101463(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 0x0010148d ---- */
void FUN_0010148d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* ---- 0x001014c3 ---- */
void FUN_001014c3(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* ---- 0x001014ea ---- */
void FUN_001014ea(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* ---- 0x00101514 ---- */
void FUN_00101514(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* ---- 0x00101541 ---- */
void FUN_00101541(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* ---- 0x00101573 ---- */
void FUN_00101573(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* ---- 0x001015d5 ---- */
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


/* ---- 0x001016b5 ---- */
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


/* ---- 0x00101770 (globalReturnsTrue) ---- */
undefined8 FUN_00101770(void)

{
  return 1;
}


/* ---- 0x0010177b (globalReturnsFalse) ---- */
undefined8 FUN_0010177b(void)

{
  return 0;
}


/* ---- 0x00101786 (globalReturnsTrueOrFalse) ---- */
int FUN_00101786(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ---- 0x001017a4 .. 0x0010181b: 18 empty functions ---- */
/* Each has identical body: push rbp; mov rbp,rsp; nop; pop rbp; ret  => void f(void){} */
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

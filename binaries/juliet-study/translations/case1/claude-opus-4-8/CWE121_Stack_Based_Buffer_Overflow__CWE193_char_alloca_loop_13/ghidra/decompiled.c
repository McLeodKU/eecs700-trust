/*
 * Ghidra native decompiler output.
 * Program: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
 * Ghidra/GhidraMCP server version: 7.0.0
 * Language: x86:LE:64:default  (gcc)
 *
 * This file contains the UNMODIFIED C-like output produced by Ghidra's
 * decompiler for every application-defined function. Functions are listed in
 * address order. CRT/startup glue (_init/_start/_fini, frame_dummy,
 * register_tm_clones, deregister_tm_clones, __do_global_dtors_aux, the PLT
 * resolver stub FUN_00101020) and all imported PLT thunks are NOT application
 * code and are excluded.
 *
 * Variable/function names are left exactly as Ghidra emitted them (FUN_<addr>).
 */

/* FUN_001011d9 @ 001011d9 -- bad() : off-by-one copy into alloca buffer */
void FUN_001011d9(void)

{
  undefined1 auStack_80 [32];
  undefined1 auStack_60 [37];
  char local_3b [11];
  size_t local_30;
  undefined1 *local_28;
  undefined1 *local_20;
  ulong local_18;
  undefined1 *local_10;

  local_20 = auStack_60;
  local_28 = auStack_80;
  auStack_60[0] = 0;
  builtin_strncpy(local_3b,"AAAAAAAAAA",0xb);
  local_10 = local_20;
  local_30 = strlen(local_3b);
  for (local_18 = 0; local_18 < local_30 + 1; local_18 = local_18 + 1) {
    local_10[local_18] = local_3b[local_18];
  }
  FUN_0010131e(local_10);
  return;
}

/* FUN_001012cf @ 001012cf -- main() (OMITGOOD build: seeds rand, calls bad) */
undefined8 FUN_001012cf(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010131e("Calling bad()...");
  FUN_001011d9();
  FUN_0010131e("Finished bad()");
  return 0;
}

/* FUN_0010131e @ 0010131e -- printLine(char *) */
void FUN_0010131e(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* FUN_00101340 @ 00101340 -- printWLine(wchar_t *) */
void FUN_00101340(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* FUN_00101371 @ 00101371 -- printIntLine(int) */
void FUN_00101371(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* FUN_00101398 @ 00101398 -- printShortLine(short) */
void FUN_00101398(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* FUN_001013c3 @ 001013c3 -- printFloatLine(float) */
void FUN_001013c3(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* FUN_001013fa @ 001013fa -- printLongLine(long) */
void FUN_001013fa(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* FUN_00101424 @ 00101424 -- printLongLongLine(int64) */
void FUN_00101424(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* FUN_0010144e @ 0010144e -- printSizeTLine(size_t) */
void FUN_0010144e(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* FUN_00101478 @ 00101478 -- printHexCharLine(char) */
void FUN_00101478(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* FUN_001014a2 @ 001014a2 -- printWcharLine(wchar_t) */
void FUN_001014a2(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* FUN_001014d8 @ 001014d8 -- printUnsignedLine(unsigned) */
void FUN_001014d8(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* FUN_001014ff @ 001014ff -- printHexUnsignedCharLine(unsigned char) */
void FUN_001014ff(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* FUN_00101529 @ 00101529 -- printDoubleLine(double) */
void FUN_00101529(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* FUN_00101556 @ 00101556 -- printStructLine(twoIntsStruct *) */
void FUN_00101556(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* FUN_00101588 @ 00101588 -- printBytesLine(unsigned char *, size_t) */
void FUN_00101588(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* FUN_001015ea @ 001015ea -- decodeHexChars(char *, size_t, const char *) */
ulong FUN_001015ea(long param_1,ulong param_2,long param_3)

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

/* FUN_001016ca @ 001016ca -- decodeHexWChars(char *, size_t, const wchar_t *) */
ulong FUN_001016ca(long param_1,ulong param_2,long param_3)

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

/* FUN_00101785 @ 00101785 -- globalReturnsTrue() */
undefined8 FUN_00101785(void)

{
  return 1;
}

/* FUN_00101790 @ 00101790 -- globalReturnsFalse() */
undefined8 FUN_00101790(void)

{
  return 0;
}

/* FUN_0010179b @ 0010179b -- globalReturnsTrueOrFalse() */
int FUN_0010179b(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* FUN_001017b9 @ 001017b9 */
void FUN_001017b9(void)

{
  return;
}

/* FUN_001017c0 @ 001017c0 */
void FUN_001017c0(void)

{
  return;
}

/* FUN_001017c7 @ 001017c7 */
void FUN_001017c7(void)

{
  return;
}

/* FUN_001017ce @ 001017ce */
void FUN_001017ce(void)

{
  return;
}

/* FUN_001017d5 @ 001017d5 */
void FUN_001017d5(void)

{
  return;
}

/* FUN_001017dc @ 001017dc */
void FUN_001017dc(void)

{
  return;
}

/* FUN_001017e3 @ 001017e3 */
void FUN_001017e3(void)

{
  return;
}

/* FUN_001017ea @ 001017ea */
void FUN_001017ea(void)

{
  return;
}

/* FUN_001017f1 @ 001017f1 */
void FUN_001017f1(void)

{
  return;
}

/* FUN_001017f8 @ 001017f8 */
void FUN_001017f8(void)

{
  return;
}

/* FUN_001017ff @ 001017ff */
void FUN_001017ff(void)

{
  return;
}

/* FUN_00101806 @ 00101806 */
void FUN_00101806(void)

{
  return;
}

/* FUN_0010180d @ 0010180d */
void FUN_0010180d(void)

{
  return;
}

/* FUN_00101814 @ 00101814 */
void FUN_00101814(void)

{
  return;
}

/* FUN_0010181b @ 0010181b */
void FUN_0010181b(void)

{
  return;
}

/* FUN_00101822 @ 00101822 */
void FUN_00101822(void)

{
  return;
}

/* FUN_00101829 @ 00101829 */
void FUN_00101829(void)

{
  return;
}

/* FUN_00101830 @ 00101830 */
void FUN_00101830(void)

{
  return;
}

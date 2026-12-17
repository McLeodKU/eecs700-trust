/*
 * Ghidra native decompiler output
 * Test identifier: CWE415_Double_Free__malloc_free_char_10
 * Binary: /binaries/juliet-study/bin/CWE415_Double_Free__malloc_free_char_10
 * Language: x86:LE:64:default (gcc)  |  Ghidra 7.0.0
 *
 * Contains all 40 application-defined functions (0x001011f9 - 0x001017b8),
 * exactly as returned by Ghidra. Not reconstructed or edited.
 * CRT/runtime glue (_DT_INIT, entry, _FINI_0, _INIT_0, _DT_FINI,
 * FUN_00101020, FUN_00101140, FUN_00101170, _DT_FINI) and library
 * PLT thunks are excluded as they are not application-defined.
 */

/* === FUN_001011f9  (bad: malloc/free/double-free) === */
void FUN_001011f9(void)

{
  undefined8 local_10;

  local_10 = (void *)0x0;
  if (DAT_00104078 != 0) {
    local_10 = malloc(100);
    if (local_10 == (void *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
    free(local_10);
  }
  if (DAT_00104078 != 0) {
    free(local_10);
  }
  return;
}

/* === FUN_00101257  (main) === */
undefined8 FUN_00101257(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012a6("Calling bad()...");
  FUN_001011f9();
  FUN_001012a6("Finished bad()");
  return 0;
}

/* === FUN_001012a6  (printLine) === */
void FUN_001012a6(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* === FUN_001012c8  (printWLine) === */
void FUN_001012c8(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* === FUN_001012f9  (printIntLine) === */
void FUN_001012f9(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* === FUN_00101320  (printShortLine) === */
void FUN_00101320(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* === FUN_0010134b  (printFloatLine) === */
void FUN_0010134b(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* === FUN_00101382  (printLongLine) === */
void FUN_00101382(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === FUN_001013ac  (printLongLongLine) === */
void FUN_001013ac(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === FUN_001013d6  (printSizeTLine) === */
void FUN_001013d6(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* === FUN_00101400  (printHexCharLine) === */
void FUN_00101400(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* === FUN_0010142a  (printWcharLine) === */
void FUN_0010142a(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* === FUN_00101460  (printUnsignedLine) === */
void FUN_00101460(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* === FUN_00101487  (printHexUnsignedCharLine) === */
void FUN_00101487(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* === FUN_001014b1  (printDoubleLine) === */
void FUN_001014b1(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* === FUN_001014de  (printIntIntLine) === */
void FUN_001014de(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* === FUN_00101510  (printBytesLine) === */
void FUN_00101510(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* === FUN_00101572  (decodeHexChars) === */
ulong FUN_00101572(long param_1,ulong param_2,long param_3)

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

/* === FUN_00101652  (decodeHexWChars) === */
ulong FUN_00101652(long param_1,ulong param_2,long param_3)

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

/* === FUN_0010170d  (globalReturnsTrue) === */
undefined8 FUN_0010170d(void)

{
  return 1;
}

/* === FUN_00101718  (globalReturnsFalse) === */
undefined8 FUN_00101718(void)

{
  return 0;
}

/* === FUN_00101723  (globalReturnsTrueOrFalse) === */
int FUN_00101723(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* === FUN_00101741 === */
void FUN_00101741(void)

{
  return;
}

/* === FUN_00101748 === */
void FUN_00101748(void)

{
  return;
}

/* === FUN_0010174f === */
void FUN_0010174f(void)

{
  return;
}

/* === FUN_00101756 === */
void FUN_00101756(void)

{
  return;
}

/* === FUN_0010175d === */
void FUN_0010175d(void)

{
  return;
}

/* === FUN_00101764 === */
void FUN_00101764(void)

{
  return;
}

/* === FUN_0010176b === */
void FUN_0010176b(void)

{
  return;
}

/* === FUN_00101772 === */
void FUN_00101772(void)

{
  return;
}

/* === FUN_00101779 === */
void FUN_00101779(void)

{
  return;
}

/* === FUN_00101780 === */
void FUN_00101780(void)

{
  return;
}

/* === FUN_00101787 === */
void FUN_00101787(void)

{
  return;
}

/* === FUN_0010178e === */
void FUN_0010178e(void)

{
  return;
}

/* === FUN_00101795 === */
void FUN_00101795(void)

{
  return;
}

/* === FUN_0010179c === */
void FUN_0010179c(void)

{
  return;
}

/* === FUN_001017a3 === */
void FUN_001017a3(void)

{
  return;
}

/* === FUN_001017aa === */
void FUN_001017aa(void)

{
  return;
}

/* === FUN_001017b1 === */
void FUN_001017b1(void)

{
  return;
}

/* === FUN_001017b8 === */
void FUN_001017b8(void)

{
  return;
}

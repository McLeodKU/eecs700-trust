/*
 * Native Ghidra decompiler output (verbatim) for application-defined functions.
 * Program: CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09
 * Binary is stripped; all application functions are named FUN_<address> by Ghidra.
 * Output below is preserved exactly as returned by the Ghidra MCP decompiler
 * (no renaming, cleanup, or correction). CRT/compiler-generated startup
 * functions (_start, _init/_fini, tm_clones, frame_dummy) are excluded.
 */

/* === main() === */
undefined8 FUN_001012b2(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101301("Calling bad()...");
  FUN_00101219();
  FUN_00101301("Finished bad()");
  return 0;
}

/* === bad() === */
void FUN_00101219(void)

{
  undefined1 local_78 [99];
  undefined1 local_15;
  char *local_10;

  local_10 = (char *)0x0;
  local_10 = malloc(0x32);
  if (local_10 != (char *)0x0) {
    *local_10 = '\0';
    memset(local_78,0x43,99);
    local_15 = 0;
    snprintf(local_10,100,"%s",local_78);
    FUN_00101301(local_10);
    free(local_10);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}

/* === printLine() === */
void FUN_00101301(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* === printWLine() === */
void FUN_00101323(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* === printIntLine() === */
void FUN_00101354(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* === printShortLine() === */
void FUN_0010137b(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* === printFloatLine() === */
void FUN_001013a6(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* === printLongLine() === */
void FUN_001013dd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === printLongLongLine() === */
void FUN_00101407(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === printSize_tLine() === */
void FUN_00101431(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* === printHexCharLine() (signed char) === */
void FUN_0010145b(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* === printWcharLine() === */
void FUN_00101485(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* === printUnsignedLine() === */
void FUN_001014bb(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* === printHexCharLine() (unsigned byte) === */
void FUN_001014e2(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* === printDoubleLine() === */
void FUN_0010150c(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* === printStructLine() === */
void FUN_00101539(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* === printBytesLine() === */
void FUN_0010156b(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* === decodeHexChars() === */
ulong FUN_001015cd(long param_1,ulong param_2,long param_3)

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

/* === decodeHexWChars() === */
ulong FUN_001016ad(long param_1,ulong param_2,long param_3)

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

/* === globalReturnsTrue() === */
undefined8 FUN_00101768(void)

{
  return 1;
}

/* === globalReturnsFalse() === */
undefined8 FUN_00101773(void)

{
  return 0;
}

/* === globalReturnsTrueOrFalse() === */
int FUN_0010177e(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/*
 * The following 18 application-defined functions all decompile to an empty
 * body (push rbp; mov rbp,rsp; nop; pop rbp; ret). In this "bad-only" build
 * the Juliet good()/goodG2B()/goodB2G() and unused io.c helpers are present
 * as empty stubs. Verbatim output is identical for each; shown once with the
 * full address list.
 *
 * FUN_0010179c, FUN_001017a3, FUN_001017aa, FUN_001017b1, FUN_001017b8,
 * FUN_001017bf, FUN_001017c6, FUN_001017cd, FUN_001017d4, FUN_001017db,
 * FUN_001017e2, FUN_001017e9, FUN_001017f0, FUN_001017f7, FUN_001017fe,
 * FUN_00101805, FUN_0010180c, FUN_00101813
 */
void FUN_0010179c(void)

{
  return;
}

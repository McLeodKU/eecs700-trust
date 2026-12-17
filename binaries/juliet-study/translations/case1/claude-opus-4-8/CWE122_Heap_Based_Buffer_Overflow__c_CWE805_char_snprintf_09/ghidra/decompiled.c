/*
 * Native GhidraMCP decompiler output (x86:LE:64, gcc) for
 * CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09
 *
 * Application-defined functions only. Output is preserved verbatim as returned
 * by the Ghidra decompiler. Functions are NOT renamed, cleaned, or corrected.
 * CRT/runtime scaffolding (entry/_start, _DT_INIT, _DT_FINI, _INIT_0, _FINI_0,
 * FUN_00101020, FUN_00101160, FUN_00101190) and PLT thunks are excluded.
 */

/* ===== FUN_00101219  (0x00101219)  bad() ===== */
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

/* ===== FUN_001012b2  (0x001012b2)  main() ===== */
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

/* ===== FUN_00101301  (0x00101301)  printLine() ===== */
void FUN_00101301(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ===== FUN_00101323  (0x00101323)  printWLine() ===== */
void FUN_00101323(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ===== FUN_00101354  (0x00101354)  printIntLine() ===== */
void FUN_00101354(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010137b  (0x0010137b)  printShortLine() ===== */
void FUN_0010137b(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_001013a6  (0x001013a6)  printFloatLine() ===== */
void FUN_001013a6(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ===== FUN_001013dd  (0x001013dd)  printLongLine() ===== */
void FUN_001013dd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101407  (0x00101407)  printLongLongLine() ===== */
void FUN_00101407(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101431  (0x00101431)  printSizeTLine() ===== */
void FUN_00101431(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ===== FUN_0010145b  (0x0010145b)  printHexCharLine() ===== */
void FUN_0010145b(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_00101485  (0x00101485)  printWcharLine() ===== */
void FUN_00101485(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ===== FUN_001014bb  (0x001014bb)  printUnsignedLine() ===== */
void FUN_001014bb(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ===== FUN_001014e2  (0x001014e2)  printHexByteLine() ===== */
void FUN_001014e2(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010150c  (0x0010150c)  printDoubleLine() ===== */
void FUN_0010150c(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ===== FUN_00101539  (0x00101539)  printIntIntLine()? ===== */
void FUN_00101539(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ===== FUN_0010156b  (0x0010156b)  printBytesLine() ===== */
void FUN_0010156b(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ===== FUN_001015cd  (0x001015cd)  decodeHexChars() ===== */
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

/* ===== FUN_001016ad  (0x001016ad)  decodeHexWChars() ===== */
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

/* ===== FUN_00101768  (0x00101768)  globalReturnsTrue() ===== */
undefined8 FUN_00101768(void)

{
  return 1;
}

/* ===== FUN_00101773  (0x00101773)  globalReturnsFalse() ===== */
undefined8 FUN_00101773(void)

{
  return 0;
}

/* ===== FUN_0010177e  (0x0010177e)  globalReturnsTrueOrFalse() ===== */
int FUN_0010177e(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ===== FUN_0010179c  (0x0010179c)  empty stub ===== */
void FUN_0010179c(void) { return; }

/* ===== FUN_001017a3  (0x001017a3)  empty stub ===== */
void FUN_001017a3(void) { return; }

/* ===== FUN_001017aa  (0x001017aa)  empty stub ===== */
void FUN_001017aa(void) { return; }

/* ===== FUN_001017b1  (0x001017b1)  empty stub ===== */
void FUN_001017b1(void) { return; }

/* ===== FUN_001017b8  (0x001017b8)  empty stub ===== */
void FUN_001017b8(void) { return; }

/* ===== FUN_001017bf  (0x001017bf)  empty stub ===== */
void FUN_001017bf(void) { return; }

/* ===== FUN_001017c6  (0x001017c6)  empty stub ===== */
void FUN_001017c6(void) { return; }

/* ===== FUN_001017cd  (0x001017cd)  empty stub ===== */
void FUN_001017cd(void) { return; }

/* ===== FUN_001017d4  (0x001017d4)  empty stub ===== */
void FUN_001017d4(void) { return; }

/* ===== FUN_001017db  (0x001017db)  empty stub ===== */
void FUN_001017db(void) { return; }

/* ===== FUN_001017e2  (0x001017e2)  empty stub ===== */
void FUN_001017e2(void) { return; }

/* ===== FUN_001017e9  (0x001017e9)  empty stub ===== */
void FUN_001017e9(void) { return; }

/* ===== FUN_001017f0  (0x001017f0)  empty stub ===== */
void FUN_001017f0(void) { return; }

/* ===== FUN_001017f7  (0x001017f7)  empty stub ===== */
void FUN_001017f7(void) { return; }

/* ===== FUN_001017fe  (0x001017fe)  empty stub ===== */
void FUN_001017fe(void) { return; }

/* ===== FUN_00101805  (0x00101805)  empty stub ===== */
void FUN_00101805(void) { return; }

/* ===== FUN_0010180c  (0x0010180c)  empty stub ===== */
void FUN_0010180c(void) { return; }

/* ===== FUN_00101813  (0x00101813)  empty stub ===== */
void FUN_00101813(void) { return; }

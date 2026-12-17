/*
 * Ghidra native decompiler output (verbatim) for application-defined functions.
 * Binary: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
 * Ghidra/GhidraMCP server version: 7.0.0
 *
 * 40 application-defined functions are included below, ordered by address.
 * 7 runtime/CRT functions were EXCLUDED as not application-defined:
 *   _DT_INIT (00101000), FUN_00101020 (.plt resolver, 00101020),
 *   entry/_start (00101130), FUN_00101160 (register_tm_clones, 00101160),
 *   FUN_00101190 (deregister_tm_clones, 00101190),
 *   _FINI_0 (__do_global_dtors_aux, 001011d0), _DT_FINI (001018a8).
 *
 * Output is reproduced exactly as returned by the decompiler. Function and
 * variable names are Ghidra's; nothing was renamed, simplified, or corrected.
 */

/* ===== FUN_00101219 (bad) ===== */

void FUN_00101219(void)

{
  char *pcVar1;
  char local_2e [14];
  void *local_20;
  int local_18;
  int local_14;
  int local_10;
  int local_c;

  local_c = -1;
  local_2e[0] = '\0';
  local_2e[1] = '\0';
  local_2e[2] = '\0';
  local_2e[3] = '\0';
  local_2e[4] = '\0';
  local_2e[5] = '\0';
  local_2e[6] = '\0';
  local_2e[7] = '\0';
  local_2e[8] = '\0';
  local_2e[9] = '\0';
  local_2e[10] = '\0';
  local_2e[0xb] = '\0';
  local_2e[0xc] = '\0';
  local_2e[0xd] = '\0';
  pcVar1 = fgets(local_2e,0xe,stdin);
  if (pcVar1 == (char *)0x0) {
    FUN_0010138c("fgets() failed.");
  }
  else {
    local_c = atoi(local_2e);
  }
  local_14 = local_c;
  local_18 = local_c;
  local_20 = malloc(0x28);
  if (local_20 != (void *)0x0) {
    for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
      *(undefined4 *)((long)local_20 + (long)local_10 * 4) = 0;
    }
    if (local_18 < 0) {
      FUN_0010138c("ERROR: Array index is negative.");
    }
    else {
      *(undefined4 *)((long)local_20 + (long)local_18 * 4) = 1;
      for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
        FUN_001013df(*(undefined4 *)((long)local_20 + (long)local_10 * 4));
      }
    }
    free(local_20);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}

/* ===== FUN_0010133d (main) ===== */

undefined8 FUN_0010133d(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010138c("Calling bad()...");
  FUN_00101219();
  FUN_0010138c("Finished bad()");
  return 0;
}

/* ===== FUN_0010138c (printLine) ===== */

void FUN_0010138c(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ===== FUN_001013ae (printWLine) ===== */

void FUN_001013ae(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ===== FUN_001013df (printIntLine) ===== */

void FUN_001013df(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ===== FUN_00101406 (printShortLine) ===== */

void FUN_00101406(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_00101431 (printFloatLine) ===== */

void FUN_00101431(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ===== FUN_00101468 (printLongLine) ===== */

void FUN_00101468(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101492 (printLongLongLine) ===== */

void FUN_00101492(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_001014bc (printSizeTLine) ===== */

void FUN_001014bc(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ===== FUN_001014e6 (printHexCharLine) ===== */

void FUN_001014e6(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_00101510 (printWcharLine) ===== */

void FUN_00101510(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ===== FUN_00101546 (printUnsignedLine) ===== */

void FUN_00101546(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ===== FUN_0010156d (printHexByteLine) ===== */

void FUN_0010156d(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ===== FUN_00101597 (printDoubleLine) ===== */

void FUN_00101597(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ===== FUN_001015c4 (printStructLine) ===== */

void FUN_001015c4(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ===== FUN_001015f6 (printBytesLine) ===== */

void FUN_001015f6(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ===== FUN_00101658 (decodeHexChars) ===== */

ulong FUN_00101658(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_001020a0,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* ===== FUN_00101738 (decodeHexWChars) ===== */

ulong FUN_00101738(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_001020a8,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}

/* ===== FUN_001017f3 (globalReturnsTrue) ===== */

undefined8 FUN_001017f3(void)

{
  return 1;
}

/* ===== FUN_001017fe (globalReturnsFalse) ===== */

undefined8 FUN_001017fe(void)

{
  return 0;
}

/* ===== FUN_00101809 (globalReturnsTrueOrFalse) ===== */

int FUN_00101809(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ===== FUN_00101827 (empty stub) ===== */

void FUN_00101827(void)

{
  return;
}

/* ===== FUN_0010182e (empty stub) ===== */

void FUN_0010182e(void)

{
  return;
}

/* ===== FUN_00101835 (empty stub) ===== */

void FUN_00101835(void)

{
  return;
}

/* ===== FUN_0010183c (empty stub) ===== */

void FUN_0010183c(void)

{
  return;
}

/* ===== FUN_00101843 (empty stub) ===== */

void FUN_00101843(void)

{
  return;
}

/* ===== FUN_0010184a (empty stub) ===== */

void FUN_0010184a(void)

{
  return;
}

/* ===== FUN_00101851 (empty stub) ===== */

void FUN_00101851(void)

{
  return;
}

/* ===== FUN_00101858 (empty stub) ===== */

void FUN_00101858(void)

{
  return;
}

/* ===== FUN_0010185f (empty stub) ===== */

void FUN_0010185f(void)

{
  return;
}

/* ===== FUN_00101866 (empty stub) ===== */

void FUN_00101866(void)

{
  return;
}

/* ===== FUN_0010186d (empty stub) ===== */

void FUN_0010186d(void)

{
  return;
}

/* ===== FUN_00101874 (empty stub) ===== */

void FUN_00101874(void)

{
  return;
}

/* ===== FUN_0010187b (empty stub) ===== */

void FUN_0010187b(void)

{
  return;
}

/* ===== FUN_00101882 (empty stub) ===== */

void FUN_00101882(void)

{
  return;
}

/* ===== FUN_00101889 (empty stub) ===== */

void FUN_00101889(void)

{
  return;
}

/* ===== FUN_00101890 (empty stub) ===== */

void FUN_00101890(void)

{
  return;
}

/* ===== FUN_00101897 (empty stub) ===== */

void FUN_00101897(void)

{
  return;
}

/* ===== FUN_0010189e (empty stub) ===== */

void FUN_0010189e(void)

{
  return;
}

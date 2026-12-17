/*
 * BugSpray Q2 (Case 1) - Native Ghidra decompiler output
 * Test identifier : CWE416_Use_After_Free__malloc_free_char_06
 * Ghidra version  : 7.0.0
 * Language        : x86:LE:64:default (gcc)
 *
 * This file contains Ghidra's UNMODIFIED C-like decompilation of every
 * application-defined function (names/variables left exactly as produced by
 * the decompiler). Library/PLT thunks and C-runtime glue (entry/_start,
 * register/deregister_tm_clones, frame_dummy, __do_global_dtors_aux,
 * _DT_INIT/_DT_FINI, _INIT_0/_FINI_0, the .plt stub FUN_00101020) are NOT
 * application-defined and are omitted.
 *
 * Functions are listed in ascending address order.
 */

/* ===== FUN_00101209  (bad: the use-after-free) ===== */

void FUN_00101209(void)

{
  void *__s;

  __s = malloc(100);
  if (__s != (void *)0x0) {
    memset(__s,0x41,99);
    *(undefined1 *)((long)__s + 99) = 0;
    free(__s);
    FUN_001012d7(__s);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}

/* ===== FUN_00101288  (main) ===== */

undefined8 FUN_00101288(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012d7("Calling bad()...");
  FUN_00101209();
  FUN_001012d7("Finished bad()");
  return 0;
}

/* ===== FUN_001012d7  (printLine, char*) ===== */

void FUN_001012d7(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ===== FUN_001012f9  (printWLine, wchar_t*) ===== */

void FUN_001012f9(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* ===== FUN_0010132a ===== */

void FUN_0010132a(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* ===== FUN_00101351 ===== */

void FUN_00101351(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_0010137c ===== */

void FUN_0010137c(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* ===== FUN_001013b3 ===== */

void FUN_001013b3(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_001013dd ===== */

void FUN_001013dd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* ===== FUN_00101407 ===== */

void FUN_00101407(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* ===== FUN_00101431 ===== */

void FUN_00101431(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* ===== FUN_0010145b ===== */

void FUN_0010145b(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* ===== FUN_00101491 ===== */

void FUN_00101491(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* ===== FUN_001014b8 ===== */

void FUN_001014b8(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* ===== FUN_001014e2 ===== */

void FUN_001014e2(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* ===== FUN_0010150f ===== */

void FUN_0010150f(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* ===== FUN_00101541  (printBytesLine) ===== */

void FUN_00101541(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* ===== FUN_001015a3  (decodeHexChars) ===== */

ulong FUN_001015a3(long param_1,ulong param_2,long param_3)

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

/* ===== FUN_00101683  (decodeHexWChars) ===== */

ulong FUN_00101683(long param_1,ulong param_2,long param_3)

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

/* ===== FUN_0010173e  (globalReturnsTrue) ===== */

undefined8 FUN_0010173e(void)

{
  return 1;
}

/* ===== FUN_00101749  (globalReturnsFalse) ===== */

undefined8 FUN_00101749(void)

{
  return 0;
}

/* ===== FUN_00101754  (globalReturnsTrueOrFalse) ===== */

int FUN_00101754(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ===== FUN_00101772 .. FUN_001017e9 : 18 empty functions =====
 * Each decompiles identically to the body shown below (push rbp; mov rbp,rsp;
 * nop; pop rbp; ret). Addresses:
 *   00101772 00101779 00101780 00101787 0010178e 00101795 0010179c 001017a3
 *   001017aa 001017b1 001017b8 001017bf 001017c6 001017cd 001017d4 001017db
 *   001017e2 001017e9
 */

void FUN_00101772(void)

{
  return;
}

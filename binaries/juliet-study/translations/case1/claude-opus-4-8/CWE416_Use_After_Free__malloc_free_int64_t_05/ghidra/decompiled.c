/*
 * Ghidra native decompiler output (verbatim, unmodified).
 * Program: CWE416_Use_After_Free__malloc_free_int64_t_05
 * Architecture: x86:LE:64:default (gcc)  little-endian
 *
 * Contains every application-defined function (40 total, all decompiled
 * successfully). CRT/runtime glue (_start/entry, _DT_INIT, _DT_FINI,
 * register_tm_clones, deregister_tm_clones, __do_global_dtors_aux,
 * frame_dummy, the _init thunk) and imported PLT thunks are excluded as
 * non-application-defined.
 *
 * Note: DAT_00104078 is a global int in .data whose value is 1.
 */

/* === bad()  -- the vulnerable function === */
void FUN_001011f9(void)

{
  ulong local_18;
  undefined8 *local_10;

  local_10 = (undefined8 *)0x0;
  if (DAT_00104078 != 0) {
    local_10 = malloc(800);
    if (local_10 == (undefined8 *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
    for (local_18 = 0; local_18 < 100; local_18 = local_18 + 1) {
      local_10[local_18] = 5;
    }
    free(local_10);
  }
  if (DAT_00104078 != 0) {
    FUN_001013df(*local_10);
  }
  return;
}

/* === main() === */
undefined8 FUN_0010128a(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012d9("Calling bad()...");
  FUN_001011f9();
  FUN_001012d9("Finished bad()");
  return 0;
}

/* === printLine === */
void FUN_001012d9(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* === printWLine === */
void FUN_001012fb(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}

/* === printIntLine === */
void FUN_0010132c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}

/* === printShortLine === */
void FUN_00101353(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}

/* === printFloatLine === */
void FUN_0010137e(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}

/* === printLongLine === */
void FUN_001013b5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === printLongLongLine (called by bad with the freed value) === */
void FUN_001013df(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}

/* === printSizeTLine === */
void FUN_00101409(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}

/* === printHexCharLine === */
void FUN_00101433(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}

/* === printWcharLine === */
void FUN_0010145d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}

/* === printUnsignedLine === */
void FUN_00101493(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}

/* === printHexByteLine === */
void FUN_001014ba(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}

/* === printDoubleLine === */
void FUN_001014e4(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}

/* === printStructLine === */
void FUN_00101511(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}

/* === printBytesLine === */
void FUN_00101543(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}

/* === decodeHexChars === */
ulong FUN_001015a5(long param_1,ulong param_2,long param_3)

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

/* === decodeHexWChars === */
ulong FUN_00101685(long param_1,ulong param_2,long param_3)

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

/* === staticReturnsTrue === */
undefined8 FUN_00101740(void)

{
  return 1;
}

/* === staticReturnsFalse === */
undefined8 FUN_0010174b(void)

{
  return 0;
}

/* === staticReturnsTrueOrFalse === */
int FUN_00101756(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* === empty/no-op functions (18) : PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET === */
void FUN_00101774(void) { return; }
void FUN_0010177b(void) { return; }
void FUN_00101782(void) { return; }
void FUN_00101789(void) { return; }
void FUN_00101790(void) { return; }
void FUN_00101797(void) { return; }
void FUN_0010179e(void) { return; }
void FUN_001017a5(void) { return; }
void FUN_001017ac(void) { return; }
void FUN_001017b3(void) { return; }
void FUN_001017ba(void) { return; }
void FUN_001017c1(void) { return; }
void FUN_001017c8(void) { return; }
void FUN_001017cf(void) { return; }
void FUN_001017d6(void) { return; }
void FUN_001017dd(void) { return; }
void FUN_001017e4(void) { return; }
void FUN_001017eb(void) { return; }

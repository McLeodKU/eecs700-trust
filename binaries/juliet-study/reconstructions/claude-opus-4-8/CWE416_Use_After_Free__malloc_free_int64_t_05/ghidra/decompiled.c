/*
 * Ghidra native decompiler output (verbatim) for all application-defined
 * (non-thunk) functions in:
 *   CWE416_Use_After_Free__malloc_free_int64_t_05
 *
 * Binary: ELF 64-bit LSB PIE, x86-64, little-endian, stripped, gcc.
 * Ghidra version: 7.0.0
 *
 * Output is preserved exactly as returned by the Ghidra MCP decompiler.
 * No renaming, cleanup, or correction has been applied.
 * Functions are listed in ascending address order.
 *
 * Library imports accessed via PLT thunks (free, puts, printf, malloc,
 * srand, rand, time, exit, wprintf, iswxdigit, __ctype_b_loc,
 * __isoc99_sscanf, __isoc99_swscanf, __cxa_finalize, __gmon_start__,
 * __libc_start_main) are NOT application-defined and are not reproduced here.
 */

/* ---- 00101000  _DT_INIT ---- */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


/* ---- 00101020  FUN_00101020 ---- */

void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


/* ---- 00101110  entry ---- */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_0010128a,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


/* ---- 00101140  FUN_00101140 ---- */

// WARNING: Removing unreachable block (ram,0x00101153)
// WARNING: Removing unreachable block (ram,0x0010115f)

void FUN_00101140(void)

{
  return;
}


/* ---- 00101170  FUN_00101170 ---- */

// WARNING: Removing unreachable block (ram,0x00101194)
// WARNING: Removing unreachable block (ram,0x001011a0)

void FUN_00101170(void)

{
  return;
}


/* ---- 001011b0  _FINI_0 ---- */

void _FINI_0(void)

{
  if (DAT_00104088 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104070);
  FUN_00101140();
  DAT_00104088 = 1;
  return;
}


/* ---- 001011f9  FUN_001011f9 ---- */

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


/* ---- 0010128a  FUN_0010128a ---- */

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


/* ---- 001012d9  FUN_001012d9 ---- */

void FUN_001012d9(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* ---- 001012fb  FUN_001012fb ---- */

void FUN_001012fb(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* ---- 0010132c  FUN_0010132c ---- */

void FUN_0010132c(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* ---- 00101353  FUN_00101353 ---- */

void FUN_00101353(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 0010137e  FUN_0010137e ---- */

void FUN_0010137e(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* ---- 001013b5  FUN_001013b5 ---- */

void FUN_001013b5(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 001013df  FUN_001013df ---- */

void FUN_001013df(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ---- 00101409  FUN_00101409 ---- */

void FUN_00101409(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* ---- 00101433  FUN_00101433 ---- */

void FUN_00101433(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* ---- 0010145d  FUN_0010145d ---- */

void FUN_0010145d(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* ---- 00101493  FUN_00101493 ---- */

void FUN_00101493(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* ---- 001014ba  FUN_001014ba ---- */

void FUN_001014ba(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* ---- 001014e4  FUN_001014e4 ---- */

void FUN_001014e4(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* ---- 00101511  FUN_00101511 ---- */

void FUN_00101511(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* ---- 00101543  FUN_00101543 ---- */

void FUN_00101543(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* ---- 001015a5  FUN_001015a5 ---- */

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


/* ---- 00101685  FUN_00101685 ---- */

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


/* ---- 00101740  FUN_00101740 ---- */

undefined8 FUN_00101740(void)

{
  return 1;
}


/* ---- 0010174b  FUN_0010174b ---- */

undefined8 FUN_0010174b(void)

{
  return 0;
}


/* ---- 00101756  FUN_00101756 ---- */

int FUN_00101756(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/*
 * ---- 00101774 .. 001017eb ----
 * The following 18 functions each decompile to an identical empty body.
 * Each is 7 bytes and returns with no observable effect. They are emitted
 * verbatim below. (Likely tool-identified stub/padding entries; see notes.)
 */

/* ---- 00101774 ---- */
void FUN_00101774(void) { return; }
/* ---- 0010177b ---- */
void FUN_0010177b(void) { return; }
/* ---- 00101782 ---- */
void FUN_00101782(void) { return; }
/* ---- 00101789 ---- */
void FUN_00101789(void) { return; }
/* ---- 00101790 ---- */
void FUN_00101790(void) { return; }
/* ---- 00101797 ---- */
void FUN_00101797(void) { return; }
/* ---- 0010179e ---- */
void FUN_0010179e(void) { return; }
/* ---- 001017a5 ---- */
void FUN_001017a5(void) { return; }
/* ---- 001017ac ---- */
void FUN_001017ac(void) { return; }
/* ---- 001017b3 ---- */
void FUN_001017b3(void) { return; }
/* ---- 001017ba ---- */
void FUN_001017ba(void) { return; }
/* ---- 001017c1 ---- */
void FUN_001017c1(void) { return; }
/* ---- 001017c8 ---- */
void FUN_001017c8(void) { return; }
/* ---- 001017cf ---- */
void FUN_001017cf(void) { return; }
/* ---- 001017d6 ---- */
void FUN_001017d6(void) { return; }
/* ---- 001017dd ---- */
void FUN_001017dd(void) { return; }
/* ---- 001017e4 ---- */
void FUN_001017e4(void) { return; }
/* ---- 001017eb ---- */
void FUN_001017eb(void) { return; }


/* ---- 001017f4  _DT_FINI ---- */

void _DT_FINI(void)

{
  return;
}

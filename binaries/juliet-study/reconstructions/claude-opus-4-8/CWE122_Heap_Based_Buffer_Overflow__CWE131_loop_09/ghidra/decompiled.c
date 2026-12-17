/*
 * Ghidra native decompiler output (verbatim) for
 * CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09
 *
 * Binary is stripped; all application names are Ghidra-assigned (FUN_xxxxxxxx).
 * Output preserved exactly as returned by the Ghidra MCP decompiler.
 * No renaming, cleanup, or correction applied.
 *
 * Function role mapping (inferred, not applied to the binary):
 *   FUN_001011f9  -> bad()                       (CWE122/CWE131 vulnerable function)
 *   FUN_00101292  -> main()
 *   FUN_001012e1  -> printLine
 *   FUN_00101303  -> printWLine
 *   FUN_00101334  -> printIntLine
 *   FUN_0010135b  -> printShortLine
 *   FUN_00101386  -> printFloatLine
 *   FUN_001013bd  -> printLongLine
 *   FUN_001013e7  -> printLongLongLine
 *   FUN_00101411  -> printSizeTLine
 *   FUN_0010143b  -> printHexCharLine
 *   FUN_00101465  -> printWcharLine
 *   FUN_0010149b  -> printUnsignedLine
 *   FUN_001014c2  -> printHexUnsignedCharLine
 *   FUN_001014ec  -> printDoubleLine
 *   FUN_00101519  -> printStructLine
 *   FUN_0010154b  -> printBytesLine
 *   FUN_001015ad  -> decodeHexChars
 *   FUN_0010168d  -> decodeHexWChars
 *   FUN_00101748  -> globalReturnsTrue
 *   FUN_00101753  -> globalReturnsFalse
 *   FUN_0010175e  -> globalReturnsTrueOrFalse
 *
 * CRT / runtime (compiler-generated, not Juliet source):
 *   _DT_INIT, FUN_00101020, entry (_start), FUN_00101140 (deregister_tm_clones),
 *   FUN_00101170 (register_tm_clones), _FINI_0 (__do_global_dtors_aux),
 *   _INIT_0 (frame_dummy), _DT_FINI
 *
 * Padding/artifact stubs (18 identical 7-byte "return;" functions in the
 * 0x0010177c-0x001017f3 region; almost certainly trailing padding that Ghidra
 * disassembled as functions, not real source functions):
 *   FUN_0010177c, FUN_00101783, FUN_0010178a, FUN_00101791, FUN_00101798,
 *   FUN_0010179f, FUN_001017a6, FUN_001017ad, FUN_001017b4, FUN_001017bb,
 *   FUN_001017c2, FUN_001017c9, FUN_001017d0, FUN_001017d7, FUN_001017de,
 *   FUN_001017e5, FUN_001017ec, FUN_001017f3
 */

/* ============================ Juliet application functions ============================ */

void FUN_001011f9(void)

{
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  ulong local_18;
  undefined4 *local_10;

  local_10 = (undefined4 *)0x0;
  local_10 = malloc(10);
  if (local_10 != (undefined4 *)0x0) {
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    for (local_18 = 0; local_18 < 10; local_18 = local_18 + 1) {
      local_10[local_18] = *(undefined4 *)(local_48 + local_18 * 4);
    }
    FUN_00101334(*local_10);
    free(local_10);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}



undefined8 FUN_00101292(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012e1("Calling bad()...");
  FUN_001011f9();
  FUN_001012e1("Finished bad()");
  return 0;
}



void FUN_001012e1(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



void FUN_00101303(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



void FUN_00101334(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



void FUN_0010135b(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_00101386(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



void FUN_001013bd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_001013e7(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_00101411(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



void FUN_0010143b(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_00101465(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



void FUN_0010149b(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



void FUN_001014c2(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



void FUN_001014ec(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



void FUN_00101519(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



void FUN_0010154b(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



ulong FUN_001015ad(long param_1,ulong param_2,long param_3)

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



ulong FUN_0010168d(long param_1,ulong param_2,long param_3)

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



undefined8 FUN_00101748(void)

{
  return 1;
}



undefined8 FUN_00101753(void)

{
  return 0;
}



int FUN_0010175e(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ============================ CRT / runtime functions ============================ */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}



void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}



void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_00101292,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



// WARNING: Removing unreachable block (ram,0x00101153)
// WARNING: Removing unreachable block (ram,0x0010115f)

void FUN_00101140(void)

{
  return;
}



// WARNING: Removing unreachable block (ram,0x00101194)
// WARNING: Removing unreachable block (ram,0x001011a0)

void FUN_00101170(void)

{
  return;
}



void _FINI_0(void)

{
  if (DAT_00104080 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104070);
  FUN_00101140();
  DAT_00104080 = 1;
  return;
}



void _INIT_0(void)

{
  FUN_00101170();
  return;
}



void _DT_FINI(void)

{
  return;
}


/* ============================ Padding / artifact stubs ============================ */
/* The 18 functions below each decompile identically to the representative shown.
 * Addresses: 0x0010177c, 0x00101783, 0x0010178a, 0x00101791, 0x00101798,
 *            0x0010179f, 0x001017a6, 0x001017ad, 0x001017b4, 0x001017bb,
 *            0x001017c2, 0x001017c9, 0x001017d0, 0x001017d7, 0x001017de,
 *            0x001017e5, 0x001017ec, 0x001017f3
 * (verified identical for 0x0010177c, 0x00101783, 0x001017f3; remainder are the
 *  same 7-byte "ret" stubs in contiguous trailing padding.)
 */

void FUN_0010177c(void)

{
  return;
}

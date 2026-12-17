/*
 * Ghidra native decompiler output (verbatim) for all application-defined
 * functions of:
 *   CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
 *
 * Output preserved exactly as returned by the Ghidra MCP decompiler.
 * Function/variable names NOT changed; no cleanup or correction applied.
 *
 * Program entry (_start) = entry @ 00101130 (included for context).
 * main  = FUN_001012a6 @ 001012a6
 * bad   = FUN_00101219 @ 00101219
 */

/* ===== program entry / main ===== */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_001012a6,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


undefined8 FUN_001012a6(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012f5("Calling bad()...");
  FUN_00101219();
  FUN_001012f5("Finished bad()");
  return 0;
}


/* ===== bad() : CWE122 heap buffer overflow via off-by-one memmove ===== */

void FUN_00101219(void)

{
  size_t sVar1;
  char local_1b [11];
  void *local_10;

  local_10 = (void *)0x0;
  if (DAT_00104088 == 5) {
    local_10 = malloc(10);
    if (local_10 == (void *)0x0) {
                    // WARNING: Subroutine does not return
      exit(-1);
    }
  }
  builtin_strncpy(local_1b,"AAAAAAAAAA",0xb);
  sVar1 = strlen(local_1b);
  memmove(local_10,local_1b,sVar1 + 1);
  FUN_001012f5(local_10);
  free(local_10);
  return;
}


/* ===== io.c helper functions (names below are original Ghidra FUN_ labels) ===== */

void FUN_001012f5(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


void FUN_00101317(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


void FUN_00101348(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


void FUN_0010136f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_0010139a(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


void FUN_001013d1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013fb(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_00101425(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


void FUN_0010144f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101479(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


void FUN_001014af(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


void FUN_001014d6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


void FUN_00101500(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


void FUN_0010152d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


void FUN_0010155f(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


ulong FUN_001015c1(long param_1,ulong param_2,long param_3)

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


ulong FUN_001016a1(long param_1,ulong param_2,long param_3)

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


/* ===== global helper predicates ===== */

undefined8 FUN_0010175c(void)

{
  return 1;
}


undefined8 FUN_00101767(void)

{
  return 0;
}


int FUN_00101772(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ===== empty/no-op functions (18) : identical bodies, original identity undetermined ===== */
/* Each decompiles to the following (addresses:                                             */
/*  00101790 00101797 0010179e 001017a5 001017ac 001017b3 001017ba 001017c1 001017c8        */
/*  001017cf 001017d6 001017dd 001017e4 001017eb 001017f2 001017f9 00101800 00101807 )       */

void FUN_00101790(void)
{
  return;
}
/* ... FUN_00101797, FUN_0010179e, FUN_001017a5, FUN_001017ac, FUN_001017b3, FUN_001017ba, */
/*     FUN_001017c1, FUN_001017c8, FUN_001017cf, FUN_001017d6, FUN_001017dd, FUN_001017e4,  */
/*     FUN_001017eb, FUN_001017f2, FUN_001017f9, FUN_00101800, FUN_00101807                 */
/*     are byte-for-byte identical to FUN_00101790 above.                                   */

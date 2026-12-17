/*
 * Ghidra native decompiler output
 * Program: CWE415_Double_Free__malloc_free_char_34
 * Language: x86:LE:64:default (gcc)
 * All 47 application-image/runtime functions (is_external=false, is_thunk=false).
 * Output preserved exactly as returned by the Ghidra MCP decompiler (names and
 * variables not modified). Functions listed in address order.
 */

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

  __libc_start_main(FUN_00101253,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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


void FUN_001011f9(void)

{
  void *__ptr;

  __ptr = malloc(100);
  if (__ptr == (void *)0x0) {
                    // WARNING: Subroutine does not return
    exit(-1);
  }
  free(__ptr);
  free(__ptr);
  return;
}


undefined8 FUN_00101253(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012a2("Calling bad()...");
  FUN_001011f9();
  FUN_001012a2("Finished bad()");
  return 0;
}


void FUN_001012a2(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


void FUN_001012c4(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


void FUN_001012f5(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


void FUN_0010131c(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101347(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


void FUN_0010137e(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013a8(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013d2(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


void FUN_001013fc(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101426(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


void FUN_0010145c(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


void FUN_00101483(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


void FUN_001014ad(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


void FUN_001014da(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


void FUN_0010150c(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


ulong FUN_0010156e(long param_1,ulong param_2,long param_3)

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


ulong FUN_0010164e(long param_1,ulong param_2,long param_3)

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


undefined8 FUN_00101709(void)

{
  return 1;
}


undefined8 FUN_00101714(void)

{
  return 0;
}


int FUN_0010171f(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


void FUN_0010173d(void)

{
  return;
}


void FUN_00101744(void)

{
  return;
}


void FUN_0010174b(void)

{
  return;
}


void FUN_00101752(void)

{
  return;
}


void FUN_00101759(void)

{
  return;
}


void FUN_00101760(void)

{
  return;
}


void FUN_00101767(void)

{
  return;
}


void FUN_0010176e(void)

{
  return;
}


void FUN_00101775(void)

{
  return;
}


void FUN_0010177c(void)

{
  return;
}


void FUN_00101783(void)

{
  return;
}


void FUN_0010178a(void)

{
  return;
}


void FUN_00101791(void)

{
  return;
}


void FUN_00101798(void)

{
  return;
}


void FUN_0010179f(void)

{
  return;
}


void FUN_001017a6(void)

{
  return;
}


void FUN_001017ad(void)

{
  return;
}


void FUN_001017b4(void)

{
  return;
}


void _DT_FINI(void)

{
  return;
}

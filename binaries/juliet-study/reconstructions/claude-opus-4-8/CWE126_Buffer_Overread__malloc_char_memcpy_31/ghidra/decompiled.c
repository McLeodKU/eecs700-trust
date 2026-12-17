/*
 * Ghidra native decompiler output
 * Binary: CWE126_Buffer_Overread__malloc_char_memcpy_31
 * Test identifier: CWE126_Buffer_Overread__malloc_char_memcpy_31
 *
 * This file contains the unmodified C-like output produced by the Ghidra
 * decompiler for every successfully decompiled application-defined (non-thunk)
 * function. Function and variable names are left as emitted by Ghidra.
 * Thunk functions (PLT stubs for libc imports) are not reproduced here.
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

  __libc_start_main(FUN_001013e8,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



// WARNING: Removing unreachable block (ram,0x00101283)
// WARNING: Removing unreachable block (ram,0x0010128f)

void FUN_00101270(void)

{
  return;
}



// WARNING: Removing unreachable block (ram,0x001012c4)
// WARNING: Removing unreachable block (ram,0x001012d0)

void FUN_001012a0(void)

{
  return;
}



void _FINI_0(void)

{
  if (DAT_00104018 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104008);
  FUN_00101270();
  DAT_00104018 = 1;
  return;
}



void FUN_00101329(void)

{
  size_t __n;
  char local_88 [99];
  undefined1 local_25;
  void *local_20;
  void *local_18;
  void *local_10;

  local_10 = (void *)0x0;
  local_10 = malloc(0x32);
  if (local_10 == (void *)0x0) {
                    // WARNING: Subroutine does not return
    exit(-1);
  }
  memset(local_10,0x41,0x31);
  *(undefined1 *)((long)local_10 + 0x31) = 0;
  local_18 = local_10;
  local_20 = local_10;
  memset(local_88,0x43,99);
  local_25 = 0;
  __n = strlen(local_88);
  memcpy(local_88,local_20,__n);
  local_25 = 0;
  FUN_0010143b(local_88);
  free(local_20);
  return;
}



undefined8 FUN_001013e8(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010143b("Calling bad()...");
  FUN_00101329();
  FUN_0010143b("Finished bad()");
  return 0;
}



void FUN_0010143b(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



void FUN_00101461(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



void FUN_00101496(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



void FUN_001014c1(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_001014f0(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



void FUN_0010152b(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_00101559(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



void FUN_00101587(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



void FUN_001015b5(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



void FUN_001015e3(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



void FUN_0010161d(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



void FUN_00101648(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



void FUN_00101676(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



void FUN_001016a7(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



void FUN_001016dd(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



ulong FUN_00101743(long param_1,ulong param_2,long param_3)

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



ulong FUN_00101827(long param_1,ulong param_2,long param_3)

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



undefined8 FUN_001018e6(void)

{
  return 1;
}



undefined8 FUN_001018f5(void)

{
  return 0;
}



int FUN_00101904(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}



void FUN_00101926(void)

{
  return;
}



void FUN_00101931(void)

{
  return;
}



void FUN_0010193c(void)

{
  return;
}



void FUN_00101947(void)

{
  return;
}



void FUN_00101952(void)

{
  return;
}



void FUN_0010195d(void)

{
  return;
}



void FUN_00101968(void)

{
  return;
}



void FUN_00101973(void)

{
  return;
}



void FUN_0010197e(void)

{
  return;
}



void FUN_00101989(void)

{
  return;
}



void FUN_00101994(void)

{
  return;
}



void FUN_0010199f(void)

{
  return;
}



void FUN_001019aa(void)

{
  return;
}



void FUN_001019b5(void)

{
  return;
}



void FUN_001019c0(void)

{
  return;
}



void FUN_001019cb(void)

{
  return;
}



void FUN_001019d6(void)

{
  return;
}



void FUN_001019e1(void)

{
  return;
}



void _DT_FINI(void)

{
  return;
}

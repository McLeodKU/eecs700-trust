/*
 * Ghidra native decompiler output (verbatim) for application-defined functions.
 * Program: CWE126_Buffer_Overread__CWE129_fgets_11
 * Ghidra version: 7.0.0  (GhidraMCP headless)
 * Binary: ELF 64-bit LSB PIE, x86-64, little-endian, stripped.
 *
 * Only application-defined functions are listed (address order). Excluded:
 *   - PLT thunks (puts, printf, fgets, atoi, rand, srand, time, wprintf,
 *     __isoc99_sscanf, __isoc99_swscanf, iswxdigit, __ctype_b_loc, __cxa_finalize, ...)
 *   - CRT / compiler-generated glue: _DT_INIT, _INIT_0, _FINI_0, _DT_FINI,
 *     entry, FUN_00101020 (deregister_tm_clones), FUN_00101130
 *     (register_tm_clones), FUN_00101160 (frame_dummy / __do_global_dtors_aux)
 *
 * For reference only, the ELF entry stub that names main is:
 *   void processEntry entry(undefined8 param_1,undefined8 param_2)
 *   { __libc_start_main(FUN_0010129c,param_2,&stack0x00000008,0,0,param_1,auStack_8); ... }
 * => main == FUN_0010129c
 */


void FUN_001011e9(void)

{
  int iVar1;
  char *pcVar2;
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  char local_1a [14];
  int local_c;

  local_c = -1;
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_1a[0] = '\0';
    local_1a[1] = '\0';
    local_1a[2] = '\0';
    local_1a[3] = '\0';
    local_1a[4] = '\0';
    local_1a[5] = '\0';
    local_1a[6] = '\0';
    local_1a[7] = '\0';
    local_1a[8] = '\0';
    local_1a[9] = '\0';
    local_1a[10] = '\0';
    local_1a[0xb] = '\0';
    local_1a[0xc] = '\0';
    local_1a[0xd] = '\0';
    pcVar2 = fgets(local_1a,0xe,stdin);
    if (pcVar2 == (char *)0x0) {
      FUN_001012eb("fgets() failed.");
    }
    else {
      local_c = atoi(local_1a);
    }
  }
  iVar1 = FUN_00101752();
  if (iVar1 != 0) {
    local_48 = (undefined1  [16])0x0;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    if (local_c < 0) {
      FUN_001012eb("ERROR: Array index is negative");
    }
    else {
      FUN_0010133e(*(undefined4 *)(local_48 + (long)local_c * 4));
    }
  }
  return;
}


undefined8 FUN_0010129c(void)

{
  time_t tVar1;

  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_001012eb("Calling bad()...");
  FUN_001011e9();
  FUN_001012eb("Finished bad()");
  return 0;
}


void FUN_001012eb(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


void FUN_0010130d(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


void FUN_0010133e(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


void FUN_00101365(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_00101390(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


void FUN_001013c7(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_001013f1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


void FUN_0010141b(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


void FUN_00101445(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


void FUN_0010146f(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


void FUN_001014a5(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


void FUN_001014cc(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


void FUN_001014f6(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


void FUN_00101523(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


void FUN_00101555(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


ulong FUN_001015b7(long param_1,ulong param_2,long param_3)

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


ulong FUN_00101697(long param_1,ulong param_2,long param_3)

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


undefined8 FUN_00101752(void)

{
  return 1;
}


undefined8 FUN_0010175d(void)

{
  return 0;
}


int FUN_00101768(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


void FUN_00101786(void)

{
  return;
}


void FUN_0010178d(void)

{
  return;
}


void FUN_00101794(void)

{
  return;
}


void FUN_0010179b(void)

{
  return;
}


void FUN_001017a2(void)

{
  return;
}


void FUN_001017a9(void)

{
  return;
}


void FUN_001017b0(void)

{
  return;
}


void FUN_001017b7(void)

{
  return;
}


void FUN_001017be(void)

{
  return;
}


void FUN_001017c5(void)

{
  return;
}


void FUN_001017cc(void)

{
  return;
}


void FUN_001017d3(void)

{
  return;
}


void FUN_001017da(void)

{
  return;
}


void FUN_001017e1(void)

{
  return;
}


void FUN_001017e8(void)

{
  return;
}


void FUN_001017ef(void)

{
  return;
}


void FUN_001017f6(void)

{
  return;
}


void FUN_001017fd(void)

{
  return;
}

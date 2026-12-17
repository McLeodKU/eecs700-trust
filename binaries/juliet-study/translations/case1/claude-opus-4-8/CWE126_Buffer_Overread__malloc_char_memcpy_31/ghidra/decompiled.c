/* Ghidra native decompiler output (GhidraMCP v7.0.0).
 * Binary: CWE126_Buffer_Overread__malloc_char_memcpy_31  (x86:LE:64, gcc, PIE)
 * Application-defined functions only, verbatim as returned by the decompiler.
 * Names/variables left exactly as Ghidra produced them (binary is stripped;
 * FUN_<addr> names are Ghidra-synthesized). Compiler/CRT glue
 * (_start/entry, register_tm_clones, deregister_tm_clones, frame_dummy,
 * _DT_INIT, _DT_FINI, _FINI_0) is excluded.
 *
 * Referenced format-string data:
 *   DAT_0010206c = "%02x"       (sscanf format, FUN_00101743)
 *   DAT_00102074 = L"%02x"      (wide swscanf format, FUN_00101827)
 */

/* ---- core testcase logic ------------------------------------------------ */

/* bad() */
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

/* main() */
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

/* printLine */
void FUN_0010143b(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}

/* ---- std_testcase io helpers (compiled in; unused by main) -------------- */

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

/* ---- global flag helpers ------------------------------------------------ */

/* globalReturnsTrue */
undefined8 FUN_001018e6(void)

{
  return 1;
}

/* globalReturnsFalse */
undefined8 FUN_001018f5(void)

{
  return 0;
}

/* globalReturnsTrueOrFalse */
int FUN_00101904(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}

/* ---- empty support stubs (0x101926 .. 0x1019e1) ------------------------- */
/* Sixteen 11-byte functions, each a bare `return;` in the decompiler output. */

void FUN_00101926(void) { return; }
void FUN_00101931(void) { return; }
void FUN_0010193c(void) { return; }
void FUN_00101947(void) { return; }
void FUN_00101952(void) { return; }
void FUN_0010195d(void) { return; }
void FUN_00101968(void) { return; }
void FUN_00101973(void) { return; }
void FUN_0010197e(void) { return; }
void FUN_00101989(void) { return; }
void FUN_00101994(void) { return; }
void FUN_0010199f(void) { return; }
void FUN_001019aa(void) { return; }
void FUN_001019b5(void) { return; }
void FUN_001019c0(void) { return; }
void FUN_001019cb(void) { return; }
void FUN_001019d6(void) { return; }
void FUN_001019e1(void) { return; }

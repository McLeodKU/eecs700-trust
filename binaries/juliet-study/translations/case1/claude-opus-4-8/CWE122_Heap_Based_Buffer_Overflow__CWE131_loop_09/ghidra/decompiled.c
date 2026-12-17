/*
 * Ghidra native decompiler output (verbatim) for application-defined functions.
 * Binary: CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09 (ELF 64-bit x86-64 PIE, stripped)
 * The binary is stripped; all application functions are named FUN_<address> by Ghidra.
 * CRT/compiler-generated functions (_start/entry, _DT_INIT, _DT_FINI, _INIT_0, _FINI_0,
 * register_tm_clones, deregister_tm_clones, PLT stub FUN_00101020) and PLT thunks
 * (malloc, free, puts, printf, etc.) are excluded as not application-defined.
 *
 * Output is reproduced exactly as returned by Ghidra MCP; not cleaned up or renamed.
 */

/* ===== FUN_001011f9  @ 001011f9  (application "bad") ===== */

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


/* ===== FUN_00101292  @ 00101292  (application "main") ===== */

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


/* ===== FUN_001012e1  @ 001012e1 ===== */

void FUN_001012e1(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* ===== FUN_00101303  @ 00101303 ===== */

void FUN_00101303(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* ===== FUN_00101334  @ 00101334 ===== */

void FUN_00101334(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* ===== FUN_0010135b  @ 0010135b ===== */

void FUN_0010135b(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* ===== FUN_00101386  @ 00101386 ===== */

void FUN_00101386(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* ===== FUN_001013bd  @ 001013bd ===== */

void FUN_001013bd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ===== FUN_001013e7  @ 001013e7 ===== */

void FUN_001013e7(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* ===== FUN_00101411  @ 00101411 ===== */

void FUN_00101411(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* ===== FUN_0010143b  @ 0010143b ===== */

void FUN_0010143b(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* ===== FUN_00101465  @ 00101465 ===== */

void FUN_00101465(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;

  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* ===== FUN_0010149b  @ 0010149b ===== */

void FUN_0010149b(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* ===== FUN_001014c2  @ 001014c2 ===== */

void FUN_001014c2(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* ===== FUN_001014ec  @ 001014ec ===== */

void FUN_001014ec(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* ===== FUN_00101519  @ 00101519 ===== */

void FUN_00101519(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* ===== FUN_0010154b  @ 0010154b ===== */

void FUN_0010154b(long param_1,ulong param_2)

{
  ulong local_10;

  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* ===== FUN_001015ad  @ 001015ad ===== */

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


/* ===== FUN_0010168d  @ 0010168d ===== */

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


/* ===== FUN_00101748  @ 00101748  (globalReturnsTrue) ===== */

undefined8 FUN_00101748(void)

{
  return 1;
}


/* ===== FUN_00101753  @ 00101753  (globalReturnsFalse) ===== */

undefined8 FUN_00101753(void)

{
  return 0;
}


/* ===== FUN_0010175e  @ 0010175e  (globalReturnsTrueOrFalse) ===== */

int FUN_0010175e(void)

{
  int iVar1;

  iVar1 = rand();
  return iVar1 % 2;
}


/* ===== FUN_0010177c  @ 0010177c  (empty stub) ===== */

void FUN_0010177c(void)

{
  return;
}


/* ===== FUN_00101783  @ 00101783  (empty stub) ===== */

void FUN_00101783(void)

{
  return;
}


/* ===== FUN_0010178a  @ 0010178a  (empty stub) ===== */

void FUN_0010178a(void)

{
  return;
}


/* ===== FUN_00101791  @ 00101791  (empty stub) ===== */

void FUN_00101791(void)

{
  return;
}


/* ===== FUN_00101798  @ 00101798  (empty stub) ===== */

void FUN_00101798(void)

{
  return;
}


/* ===== FUN_0010179f  @ 0010179f  (empty stub) ===== */

void FUN_0010179f(void)

{
  return;
}


/* ===== FUN_001017a6  @ 001017a6  (empty stub) ===== */

void FUN_001017a6(void)

{
  return;
}


/* ===== FUN_001017ad  @ 001017ad  (empty stub) ===== */

void FUN_001017ad(void)

{
  return;
}


/* ===== FUN_001017b4  @ 001017b4  (empty stub) ===== */

void FUN_001017b4(void)

{
  return;
}


/* ===== FUN_001017bb  @ 001017bb  (empty stub) ===== */

void FUN_001017bb(void)

{
  return;
}


/* ===== FUN_001017c2  @ 001017c2  (empty stub) ===== */

void FUN_001017c2(void)

{
  return;
}


/* ===== FUN_001017c9  @ 001017c9  (empty stub) ===== */

void FUN_001017c9(void)

{
  return;
}


/* ===== FUN_001017d0  @ 001017d0  (empty stub) ===== */

void FUN_001017d0(void)

{
  return;
}


/* ===== FUN_001017d7  @ 001017d7  (empty stub) ===== */

void FUN_001017d7(void)

{
  return;
}


/* ===== FUN_001017de  @ 001017de  (empty stub) ===== */

void FUN_001017de(void)

{
  return;
}


/* ===== FUN_001017e5  @ 001017e5  (empty stub) ===== */

void FUN_001017e5(void)

{
  return;
}


/* ===== FUN_001017ec  @ 001017ec  (empty stub) ===== */

void FUN_001017ec(void)

{
  return;
}


/* ===== FUN_001017f3  @ 001017f3  (empty stub) ===== */

void FUN_001017f3(void)

{
  return;
}

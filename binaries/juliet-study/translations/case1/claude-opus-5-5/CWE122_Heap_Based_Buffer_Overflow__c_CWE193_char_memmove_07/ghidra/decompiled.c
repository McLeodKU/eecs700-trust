/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_00101219 @ 0x00101219 =====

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


// ===== FUN_001012a6 @ 0x001012a6 =====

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


// ===== FUN_001012f5 @ 0x001012f5 =====

void FUN_001012f5(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_00101317 @ 0x00101317 =====

void FUN_00101317(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_00101348 @ 0x00101348 =====

void FUN_00101348(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_0010136f @ 0x0010136f =====

void FUN_0010136f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_0010139a @ 0x0010139a =====

void FUN_0010139a(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_001013d1 @ 0x001013d1 =====

void FUN_001013d1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001013fb @ 0x001013fb =====

void FUN_001013fb(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101425 @ 0x00101425 =====

void FUN_00101425(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_0010144f @ 0x0010144f =====

void FUN_0010144f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101479 @ 0x00101479 =====

void FUN_00101479(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_001014af @ 0x001014af =====

void FUN_001014af(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_001014d6 @ 0x001014d6 =====

void FUN_001014d6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_00101500 @ 0x00101500 =====

void FUN_00101500(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_0010152d @ 0x0010152d =====

void FUN_0010152d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_0010155f @ 0x0010155f =====

void FUN_0010155f(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_001015c1 @ 0x001015c1 =====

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


// ===== FUN_001016a1 @ 0x001016a1 =====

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


// ===== FUN_0010175c @ 0x0010175c =====

undefined8 FUN_0010175c(void)

{
  return 1;
}


// ===== FUN_00101767 @ 0x00101767 =====

undefined8 FUN_00101767(void)

{
  return 0;
}


// ===== FUN_00101772 @ 0x00101772 =====

int FUN_00101772(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_00101790 @ 0x00101790 =====

void FUN_00101790(void)

{
  return;
}


// ===== FUN_00101797 @ 0x00101797 =====

void FUN_00101797(void)

{
  return;
}


// ===== FUN_0010179e @ 0x0010179e =====

void FUN_0010179e(void)

{
  return;
}


// ===== FUN_001017a5 @ 0x001017a5 =====

void FUN_001017a5(void)

{
  return;
}


// ===== FUN_001017ac @ 0x001017ac =====

void FUN_001017ac(void)

{
  return;
}


// ===== FUN_001017b3 @ 0x001017b3 =====

void FUN_001017b3(void)

{
  return;
}


// ===== FUN_001017ba @ 0x001017ba =====

void FUN_001017ba(void)

{
  return;
}


// ===== FUN_001017c1 @ 0x001017c1 =====

void FUN_001017c1(void)

{
  return;
}


// ===== FUN_001017c8 @ 0x001017c8 =====

void FUN_001017c8(void)

{
  return;
}


// ===== FUN_001017cf @ 0x001017cf =====

void FUN_001017cf(void)

{
  return;
}


// ===== FUN_001017d6 @ 0x001017d6 =====

void FUN_001017d6(void)

{
  return;
}


// ===== FUN_001017dd @ 0x001017dd =====

void FUN_001017dd(void)

{
  return;
}


// ===== FUN_001017e4 @ 0x001017e4 =====

void FUN_001017e4(void)

{
  return;
}


// ===== FUN_001017eb @ 0x001017eb =====

void FUN_001017eb(void)

{
  return;
}


// ===== FUN_001017f2 @ 0x001017f2 =====

void FUN_001017f2(void)

{
  return;
}


// ===== FUN_001017f9 @ 0x001017f9 =====

void FUN_001017f9(void)

{
  return;
}


// ===== FUN_00101800 @ 0x00101800 =====

void FUN_00101800(void)

{
  return;
}


// ===== FUN_00101807 @ 0x00101807 =====

void FUN_00101807(void)

{
  return;
}


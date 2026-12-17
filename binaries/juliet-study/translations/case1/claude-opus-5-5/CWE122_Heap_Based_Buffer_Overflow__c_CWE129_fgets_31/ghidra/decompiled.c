/*
 * Native Ghidra decompiler output (Ghidra MCP get_functions, field decompiled_code)
 * Program: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
 * Application-defined functions: 40, decompiled: 40, failed: 0
 * Decompiled via Ghidra MCP in this Q2 session (batches of <=20); output is unmodified,
 * only the "// ===== ... =====" separator lines were added.
 */


// ===== FUN_00101219 @ 0x00101219 =====

void FUN_00101219(void)

{
  char *pcVar1;
  char local_2e [14];
  void *local_20;
  int local_18;
  int local_14;
  int local_10;
  int local_c;
  
  local_c = -1;
  local_2e[0] = '\0';
  local_2e[1] = '\0';
  local_2e[2] = '\0';
  local_2e[3] = '\0';
  local_2e[4] = '\0';
  local_2e[5] = '\0';
  local_2e[6] = '\0';
  local_2e[7] = '\0';
  local_2e[8] = '\0';
  local_2e[9] = '\0';
  local_2e[10] = '\0';
  local_2e[0xb] = '\0';
  local_2e[0xc] = '\0';
  local_2e[0xd] = '\0';
  pcVar1 = fgets(local_2e,0xe,stdin);
  if (pcVar1 == (char *)0x0) {
    FUN_0010138c("fgets() failed.");
  }
  else {
    local_c = atoi(local_2e);
  }
  local_14 = local_c;
  local_18 = local_c;
  local_20 = malloc(0x28);
  if (local_20 != (void *)0x0) {
    for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
      *(undefined4 *)((long)local_20 + (long)local_10 * 4) = 0;
    }
    if (local_18 < 0) {
      FUN_0010138c("ERROR: Array index is negative.");
    }
    else {
      *(undefined4 *)((long)local_20 + (long)local_18 * 4) = 1;
      for (local_10 = 0; local_10 < 10; local_10 = local_10 + 1) {
        FUN_001013df(*(undefined4 *)((long)local_20 + (long)local_10 * 4));
      }
    }
    free(local_20);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}


// ===== FUN_0010133d @ 0x0010133d =====

undefined8 FUN_0010133d(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_0010138c("Calling bad()...");
  FUN_00101219();
  FUN_0010138c("Finished bad()");
  return 0;
}


// ===== FUN_0010138c @ 0x0010138c =====

void FUN_0010138c(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


// ===== FUN_001013ae @ 0x001013ae =====

void FUN_001013ae(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


// ===== FUN_001013df @ 0x001013df =====

void FUN_001013df(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


// ===== FUN_00101406 @ 0x00101406 =====

void FUN_00101406(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101431 @ 0x00101431 =====

void FUN_00101431(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


// ===== FUN_00101468 @ 0x00101468 =====

void FUN_00101468(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_00101492 @ 0x00101492 =====

void FUN_00101492(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


// ===== FUN_001014bc @ 0x001014bc =====

void FUN_001014bc(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


// ===== FUN_001014e6 @ 0x001014e6 =====

void FUN_001014e6(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


// ===== FUN_00101510 @ 0x00101510 =====

void FUN_00101510(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


// ===== FUN_00101546 @ 0x00101546 =====

void FUN_00101546(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


// ===== FUN_0010156d @ 0x0010156d =====

void FUN_0010156d(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


// ===== FUN_00101597 @ 0x00101597 =====

void FUN_00101597(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


// ===== FUN_001015c4 @ 0x001015c4 =====

void FUN_001015c4(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


// ===== FUN_001015f6 @ 0x001015f6 =====

void FUN_001015f6(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


// ===== FUN_00101658 @ 0x00101658 =====

ulong FUN_00101658(long param_1,ulong param_2,long param_3)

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


// ===== FUN_00101738 @ 0x00101738 =====

ulong FUN_00101738(long param_1,ulong param_2,long param_3)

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


// ===== FUN_001017f3 @ 0x001017f3 =====

undefined8 FUN_001017f3(void)

{
  return 1;
}


// ===== FUN_001017fe @ 0x001017fe =====

undefined8 FUN_001017fe(void)

{
  return 0;
}


// ===== FUN_00101809 @ 0x00101809 =====

int FUN_00101809(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


// ===== FUN_00101827 @ 0x00101827 =====

void FUN_00101827(void)

{
  return;
}


// ===== FUN_0010182e @ 0x0010182e =====

void FUN_0010182e(void)

{
  return;
}


// ===== FUN_00101835 @ 0x00101835 =====

void FUN_00101835(void)

{
  return;
}


// ===== FUN_0010183c @ 0x0010183c =====

void FUN_0010183c(void)

{
  return;
}


// ===== FUN_00101843 @ 0x00101843 =====

void FUN_00101843(void)

{
  return;
}


// ===== FUN_0010184a @ 0x0010184a =====

void FUN_0010184a(void)

{
  return;
}


// ===== FUN_00101851 @ 0x00101851 =====

void FUN_00101851(void)

{
  return;
}


// ===== FUN_00101858 @ 0x00101858 =====

void FUN_00101858(void)

{
  return;
}


// ===== FUN_0010185f @ 0x0010185f =====

void FUN_0010185f(void)

{
  return;
}


// ===== FUN_00101866 @ 0x00101866 =====

void FUN_00101866(void)

{
  return;
}


// ===== FUN_0010186d @ 0x0010186d =====

void FUN_0010186d(void)

{
  return;
}


// ===== FUN_00101874 @ 0x00101874 =====

void FUN_00101874(void)

{
  return;
}


// ===== FUN_0010187b @ 0x0010187b =====

void FUN_0010187b(void)

{
  return;
}


// ===== FUN_00101882 @ 0x00101882 =====

void FUN_00101882(void)

{
  return;
}


// ===== FUN_00101889 @ 0x00101889 =====

void FUN_00101889(void)

{
  return;
}


// ===== FUN_00101890 @ 0x00101890 =====

void FUN_00101890(void)

{
  return;
}


// ===== FUN_00101897 @ 0x00101897 =====

void FUN_00101897(void)

{
  return;
}


// ===== FUN_0010189e @ 0x0010189e =====

void FUN_0010189e(void)

{
  return;
}


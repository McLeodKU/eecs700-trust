/* Ghidra native decompiler output; functions concatenated in address order. */

/* _DT_INIT @ 00101000 */

void _DT_INIT(void)

{
  __gmon_start__();
  return;
}


/* FUN_00101020 @ 00101020 */

void FUN_00101020(void)

{
  (*(code *)(undefined *)0x0)();
  return;
}


/* entry @ 00101130 */

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_001012a6,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}


/* FUN_00101160 @ 00101160 */

// WARNING: Removing unreachable block (ram,0x00101173)
// WARNING: Removing unreachable block (ram,0x0010117f)

void FUN_00101160(void)

{
  return;
}


/* FUN_00101190 @ 00101190 */

// WARNING: Removing unreachable block (ram,0x001011b4)
// WARNING: Removing unreachable block (ram,0x001011c0)

void FUN_00101190(void)

{
  return;
}


/* _FINI_0 @ 001011d0 */

void _FINI_0(void)

{
  if (DAT_00104098 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104080);
  FUN_00101160();
  DAT_00104098 = 1;
  return;
}


/* FUN_00101219 @ 00101219 */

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


/* FUN_001012a6 @ 001012a6 */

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


/* FUN_001012f5 @ 001012f5 */

void FUN_001012f5(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}


/* FUN_00101317 @ 00101317 */

void FUN_00101317(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}


/* FUN_00101348 @ 00101348 */

void FUN_00101348(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}


/* FUN_0010136f @ 0010136f */

void FUN_0010136f(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}


/* FUN_0010139a @ 0010139a */

void FUN_0010139a(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}


/* FUN_001013d1 @ 001013d1 */

void FUN_001013d1(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* FUN_001013fb @ 001013fb */

void FUN_001013fb(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}


/* FUN_00101425 @ 00101425 */

void FUN_00101425(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}


/* FUN_0010144f @ 0010144f */

void FUN_0010144f(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}


/* FUN_00101479 @ 00101479 */

void FUN_00101479(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}


/* FUN_001014af @ 001014af */

void FUN_001014af(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}


/* FUN_001014d6 @ 001014d6 */

void FUN_001014d6(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}


/* FUN_00101500 @ 00101500 */

void FUN_00101500(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}


/* FUN_0010152d @ 0010152d */

void FUN_0010152d(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}


/* FUN_0010155f @ 0010155f */

void FUN_0010155f(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}


/* FUN_001015c1 @ 001015c1 */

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


/* FUN_001016a1 @ 001016a1 */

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


/* FUN_0010175c @ 0010175c */

undefined8 FUN_0010175c(void)

{
  return 1;
}


/* FUN_00101767 @ 00101767 */

undefined8 FUN_00101767(void)

{
  return 0;
}


/* FUN_00101772 @ 00101772 */

int FUN_00101772(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}


/* FUN_00101790 @ 00101790 */

void FUN_00101790(void)

{
  return;
}


/* FUN_00101797 @ 00101797 */

void FUN_00101797(void)

{
  return;
}


/* FUN_0010179e @ 0010179e */

void FUN_0010179e(void)

{
  return;
}


/* FUN_001017a5 @ 001017a5 */

void FUN_001017a5(void)

{
  return;
}


/* FUN_001017ac @ 001017ac */

void FUN_001017ac(void)

{
  return;
}


/* FUN_001017b3 @ 001017b3 */

void FUN_001017b3(void)

{
  return;
}


/* FUN_001017ba @ 001017ba */

void FUN_001017ba(void)

{
  return;
}


/* FUN_001017c1 @ 001017c1 */

void FUN_001017c1(void)

{
  return;
}


/* FUN_001017c8 @ 001017c8 */

void FUN_001017c8(void)

{
  return;
}


/* FUN_001017cf @ 001017cf */

void FUN_001017cf(void)

{
  return;
}


/* FUN_001017d6 @ 001017d6 */

void FUN_001017d6(void)

{
  return;
}


/* FUN_001017dd @ 001017dd */

void FUN_001017dd(void)

{
  return;
}


/* FUN_001017e4 @ 001017e4 */

void FUN_001017e4(void)

{
  return;
}


/* FUN_001017eb @ 001017eb */

void FUN_001017eb(void)

{
  return;
}


/* FUN_001017f2 @ 001017f2 */

void FUN_001017f2(void)

{
  return;
}


/* FUN_001017f9 @ 001017f9 */

void FUN_001017f9(void)

{
  return;
}


/* FUN_00101800 @ 00101800 */

void FUN_00101800(void)

{
  return;
}


/* FUN_00101807 @ 00101807 */

void FUN_00101807(void)

{
  return;
}


/* _DT_FINI @ 00101810 */

void _DT_FINI(void)

{
  return;
}




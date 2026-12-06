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
  
  __libc_start_main(FUN_001012b2,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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
  if (DAT_00104090 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104080);
  FUN_00101160();
  DAT_00104090 = 1;
  return;
}



/* FUN_00101219 @ 00101219 */

void FUN_00101219(void)

{
  undefined1 local_78 [99];
  undefined1 local_15;
  char *local_10;
  
  local_10 = (char *)0x0;
  local_10 = malloc(0x32);
  if (local_10 != (char *)0x0) {
    *local_10 = '\0';
    memset(local_78,0x43,99);
    local_15 = 0;
    snprintf(local_10,100,"%s",local_78);
    FUN_00101301(local_10);
    free(local_10);
    return;
  }
                    // WARNING: Subroutine does not return
  exit(-1);
}



/* FUN_001012b2 @ 001012b2 */

undefined8 FUN_001012b2(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101301("Calling bad()...");
  FUN_00101219();
  FUN_00101301("Finished bad()");
  return 0;
}



/* FUN_00101301 @ 00101301 */

void FUN_00101301(char *param_1)

{
  if (param_1 != (char *)0x0) {
    puts(param_1);
  }
  return;
}



/* FUN_00101323 @ 00101323 */

void FUN_00101323(long param_1)

{
  if (param_1 != 0) {
    wprintf(L"%ls\n",param_1);
  }
  return;
}



/* FUN_00101354 @ 00101354 */

void FUN_00101354(uint param_1)

{
  printf("%d\n",(ulong)param_1);
  return;
}



/* FUN_0010137b @ 0010137b */

void FUN_0010137b(short param_1)

{
  printf("%hd\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_001013a6 @ 001013a6 */

void FUN_001013a6(float param_1)

{
  printf("%f\n",(double)param_1);
  return;
}



/* FUN_001013dd @ 001013dd */

void FUN_001013dd(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_00101407 @ 00101407 */

void FUN_00101407(undefined8 param_1)

{
  printf("%ld\n",param_1);
  return;
}



/* FUN_00101431 @ 00101431 */

void FUN_00101431(undefined8 param_1)

{
  printf("%zu\n",param_1);
  return;
}



/* FUN_0010145b @ 0010145b */

void FUN_0010145b(char param_1)

{
  printf("%02x\n",(ulong)(uint)(int)param_1);
  return;
}



/* FUN_00101485 @ 00101485 */

void FUN_00101485(undefined4 param_1)

{
  undefined4 local_10;
  undefined4 local_c;
  
  local_c = 0;
  local_10 = param_1;
  printf("%ls\n",&local_10);
  return;
}



/* FUN_001014bb @ 001014bb */

void FUN_001014bb(uint param_1)

{
  printf("%u\n",(ulong)param_1);
  return;
}



/* FUN_001014e2 @ 001014e2 */

void FUN_001014e2(byte param_1)

{
  printf("%02x\n",(ulong)param_1);
  return;
}



/* FUN_0010150c @ 0010150c */

void FUN_0010150c(undefined8 param_1)

{
  printf("%g\n",param_1);
  return;
}



/* FUN_00101539 @ 00101539 */

void FUN_00101539(uint *param_1)

{
  printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]);
  return;
}



/* FUN_0010156b @ 0010156b */

void FUN_0010156b(long param_1,ulong param_2)

{
  ulong local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 1) {
    printf("%02x",(ulong)*(byte *)(local_10 + param_1));
  }
  puts("");
  return;
}



/* FUN_001015cd @ 001015cd */

ulong FUN_001015cd(long param_1,ulong param_2,long param_3)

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
    __isoc99_sscanf(local_10 * 2 + param_3,&DAT_00102070,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_001016ad @ 001016ad */

ulong FUN_001016ad(long param_1,ulong param_2,long param_3)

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
    __isoc99_swscanf(local_10 * 8 + param_3,&DAT_00102078,local_14);
    *(char *)(local_10 + param_1) = local_14[0];
    local_10 = local_10 + 1;
  }
  return local_10;
}



/* FUN_00101768 @ 00101768 */

undefined8 FUN_00101768(void)

{
  return 1;
}



/* FUN_00101773 @ 00101773 */

undefined8 FUN_00101773(void)

{
  return 0;
}



/* FUN_0010177e @ 0010177e */

int FUN_0010177e(void)

{
  int iVar1;
  
  iVar1 = rand();
  return iVar1 % 2;
}



/* FUN_0010179c @ 0010179c */

void FUN_0010179c(void)

{
  return;
}



/* FUN_001017a3 @ 001017a3 */

void FUN_001017a3(void)

{
  return;
}



/* FUN_001017aa @ 001017aa */

void FUN_001017aa(void)

{
  return;
}



/* FUN_001017b1 @ 001017b1 */

void FUN_001017b1(void)

{
  return;
}



/* FUN_001017b8 @ 001017b8 */

void FUN_001017b8(void)

{
  return;
}



/* FUN_001017bf @ 001017bf */

void FUN_001017bf(void)

{
  return;
}



/* FUN_001017c6 @ 001017c6 */

void FUN_001017c6(void)

{
  return;
}



/* FUN_001017cd @ 001017cd */

void FUN_001017cd(void)

{
  return;
}



/* FUN_001017d4 @ 001017d4 */

void FUN_001017d4(void)

{
  return;
}



/* FUN_001017db @ 001017db */

void FUN_001017db(void)

{
  return;
}



/* FUN_001017e2 @ 001017e2 */

void FUN_001017e2(void)

{
  return;
}



/* FUN_001017e9 @ 001017e9 */

void FUN_001017e9(void)

{
  return;
}



/* FUN_001017f0 @ 001017f0 */

void FUN_001017f0(void)

{
  return;
}



/* FUN_001017f7 @ 001017f7 */

void FUN_001017f7(void)

{
  return;
}



/* FUN_001017fe @ 001017fe */

void FUN_001017fe(void)

{
  return;
}



/* FUN_00101805 @ 00101805 */

void FUN_00101805(void)

{
  return;
}



/* FUN_0010180c @ 0010180c */

void FUN_0010180c(void)

{
  return;
}



/* FUN_00101813 @ 00101813 */

void FUN_00101813(void)

{
  return;
}



/* _DT_FINI @ 0010181c */

void _DT_FINI(void)

{
  return;
}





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
  
  __libc_start_main(FUN_001012c1,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}

// WARNING: Removing unreachable block (ram,0x00101143)
// WARNING: Removing unreachable block (ram,0x0010114f)

void FUN_00101130(void)

{
  return;
}

// WARNING: Removing unreachable block (ram,0x00101184)
// WARNING: Removing unreachable block (ram,0x00101190)

void FUN_00101160(void)

{
  return;
}

void _FINI_0(void)

{
  if (DAT_00104078 != '\0') {
    return;
  }
  __cxa_finalize(PTR_LOOP_00104068);
  FUN_00101130();
  DAT_00104078 = 1;
  return;
}

void FUN_001011e9(void)

{
  wchar_t awStack_340 [102];
  wchar_t local_1a8 [99];
  undefined4 local_1c;
  wchar_t *local_18;
  wchar_t *local_10;
  
  local_18 = awStack_340;
  wmemset(local_18,L'A',99);
  local_18[99] = L'\0';
  local_10 = local_18 + -8;
  wmemset(local_1a8,L'C',99);
  local_1c = 0;
  memcpy(local_10,local_1a8,400);
  local_10[99] = L'\0';
  FUN_00101332(local_10);
  return;
}

undefined8 FUN_001012c1(void)

{
  time_t tVar1;
  
  tVar1 = time((time_t *)0x0);
  srand((uint)tVar1);
  FUN_00101310("Calling bad()...");
  FUN_001011e9();
  FUN_00101310("Finished bad()");
  return 0;
}

void FUN_00101310(char *param_1)
{
  if (param_1 != (char *)0x0) puts(param_1);
}

void FUN_00101332(long param_1)
{
  if (param_1 != 0) wprintf(L"%ls\n",param_1);
}

void FUN_00101363(uint param_1) { printf("%d\n",(ulong)param_1); }
void FUN_0010138a(short param_1) { printf("%hd\n",(ulong)(uint)(int)param_1); }
void FUN_001013b5(float param_1) { printf("%f\n",(double)param_1); }
void FUN_001013ec(undefined8 param_1) { printf("%ld\n",param_1); }
void FUN_00101416(undefined8 param_1) { printf("%ld\n",param_1); }
void FUN_00101440(undefined8 param_1) { printf("%zu\n",param_1); }
void FUN_0010146a(char param_1) { printf("%02x\n",(ulong)(uint)(int)param_1); }
void FUN_00101494(undefined4 param_1) { undefined4 local_10; undefined4 local_c; local_c=0; local_10=param_1; printf("%ls\n",&local_10); }
void FUN_001014ca(uint param_1) { printf("%u\n",(ulong)param_1); }
void FUN_001014f1(byte param_1) { printf("%02x\n",(ulong)param_1); }
void FUN_0010151b(undefined8 param_1) { printf("%g\n",param_1); }
void FUN_00101548(uint *param_1) { printf("%d -- %d\n",(ulong)*param_1,(ulong)param_1[1]); }

void FUN_0010157a(long param_1,ulong param_2)
{
  ulong local_10;
  for (local_10=0; local_10<param_2; local_10=local_10+1) printf("%02x",(ulong)*(byte *)(local_10+param_1));
  puts("");
}

ulong FUN_001015dc(long param_1,ulong param_2,long param_3)
{
  ushort **ppuVar1; undefined1 local_14 [4]; ulong local_10;
  local_10=0;
  while (true) {
    if (param_2<=local_10) return local_10;
    ppuVar1=__ctype_b_loc();
    if (((*ppuVar1)[*(char *)(param_3+local_10*2)]&0x1000)==0) break;
    ppuVar1=__ctype_b_loc();
    if (((*ppuVar1)[*(char *)(param_3+local_10*2+1)]&0x1000)==0) return local_10;
    __isoc99_sscanf(local_10*2+param_3,&DAT_0010206c,local_14);
    *(char *)(local_10+param_1)=local_14[0]; local_10=local_10+1;
  }
  return local_10;
}

ulong FUN_001016bc(long param_1,ulong param_2,long param_3)
{
  int iVar1; undefined1 local_14 [4]; ulong local_10;
  local_10=0;
  while (true) {
    if (param_2<=local_10) return local_10;
    iVar1=iswxdigit(*(wint_t *)(param_3+local_10*8)); if (iVar1==0) break;
    iVar1=iswxdigit(*(wint_t *)(param_3+local_10*8+4)); if (iVar1==0) return local_10;
    __isoc99_swscanf(local_10*8+param_3,&DAT_00102074,local_14);
    *(char *)(local_10+param_1)=local_14[0]; local_10=local_10+1;
  }
  return local_10;
}

undefined8 FUN_00101777(void) { return 1; }
undefined8 FUN_00101782(void) { return 0; }
int FUN_0010178d(void) { int iVar1=rand(); return iVar1%2; }
void FUN_001017ab(void) { return; }
void FUN_001017b2(void) { return; }
void FUN_001017b9(void) { return; }
void FUN_001017c0(void) { return; }
void FUN_001017c7(void) { return; }
void FUN_001017ce(void) { return; }
void FUN_001017d5(void) { return; }
void FUN_001017dc(void) { return; }
void FUN_001017e3(void) { return; }
void FUN_001017ea(void) { return; }
void FUN_001017f1(void) { return; }
void FUN_001017f8(void) { return; }
void FUN_001017ff(void) { return; }
void FUN_00101806(void) { return; }
void FUN_0010180d(void) { return; }
void FUN_00101814(void) { return; }
void FUN_0010181b(void) { return; }
void FUN_00101822(void) { return; }
void _DT_FINI(void) { return; }

; BugSpray Q2 / Case 2 — raw Ghidra disassembly evidence record
; Binary: CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09
; Format: ELF x86:LE:64 (gcc), image base 0x00100000
; Source: GhidraMCP disassemble_function / read_memory (NO decompiler used)
; Only application-defined functions are listed (CRT/PLT stubs excluded).
; Instructions are reproduced exactly as returned by Ghidra.

;==============================================================
; entry / _start @ 0x00101110  (CRT, listed for reference only;
;   loads main=0x00101292 into RDI for __libc_start_main)
;==============================================================
00101110  XOR EBP,EBP
00101112  MOV R9,RDX
00101115  POP RSI
00101116  MOV RDX,RSP
00101119  AND RSP,-0x10
0010111d  PUSH RAX
0010111e  PUSH RSP
0010111f  XOR R8D,R8D
00101122  XOR ECX,ECX
00101124  LEA RDI,[0x101292]
0010112b  CALL qword ptr [0x00103fc0]
00101131  HLT

;==============================================================
; FUN_001011f9  ->  bad()
;==============================================================
001011f9  PUSH RBP
001011fa  MOV RBP,RSP
001011fd  SUB RSP,0x40
00101201  MOV qword ptr [RBP + -0x8],0x0
00101209  MOV EAX,dword ptr [0x00102088]      ; GLOBAL_CONST_TRUE (==1)
0010120f  TEST EAX,EAX
00101211  JZ 0x00101232
00101213  MOV EDI,0xa                         ; malloc size = 10 BYTES
00101218  CALL 0x001010a0                      ; malloc
0010121d  MOV qword ptr [RBP + -0x8],RAX
00101221  CMP qword ptr [RBP + -0x8],0x0
00101226  JNZ 0x00101232
00101228  MOV EDI,0xffffffff
0010122d  CALL 0x001010d0                      ; exit(-1)
00101232  PXOR XMM0,XMM0
00101236  MOVAPS xmmword ptr [RBP + -0x40],XMM0 ; int source[10] = {0}
0010123a  MOVAPS xmmword ptr [RBP + -0x30],XMM0
0010123e  MOVQ qword ptr [RBP + -0x20],XMM0
00101243  MOV qword ptr [RBP + -0x10],0x0      ; i = 0
0010124b  JMP 0x0010126f
0010124d  MOV RAX,qword ptr [RBP + -0x10]
00101251  LEA RDX,[RAX*0x4]                    ; i * 4  (int stride)
00101259  MOV RAX,qword ptr [RBP + -0x8]
0010125d  ADD RDX,RAX                          ; &data[i]
00101260  MOV RAX,qword ptr [RBP + -0x10]
00101264  MOV EAX,dword ptr [RBP + RAX*0x4 + -0x40] ; source[i]
00101268  MOV dword ptr [RDX],EAX              ; data[i] = source[i]  (4-byte write)
0010126a  ADD qword ptr [RBP + -0x10],0x1
0010126f  CMP qword ptr [RBP + -0x10],0x9      ; i <= 9  (10 iterations)
00101274  JBE 0x0010124d
00101276  MOV RAX,qword ptr [RBP + -0x8]
0010127a  MOV EAX,dword ptr [RAX]              ; data[0]
0010127c  MOV EDI,EAX
0010127e  CALL 0x00101334                      ; printIntLine(data[0])
00101283  MOV RAX,qword ptr [RBP + -0x8]
00101287  MOV RDI,RAX
0010128a  CALL 0x00101030                      ; free(data)
0010128f  NOP
00101290  LEAVE
00101291  RET

;==============================================================
; FUN_00101292  ->  main()
;==============================================================
00101292  PUSH RBP
00101293  MOV RBP,RSP
00101296  SUB RSP,0x10
0010129a  MOV dword ptr [RBP + -0x4],EDI       ; argc
0010129d  MOV qword ptr [RBP + -0x10],RSI      ; argv
001012a1  MOV EDI,0x0
001012a6  CALL 0x00101090                      ; time(NULL)
001012ab  MOV EDI,EAX
001012ad  CALL 0x00101070                      ; srand(...)
001012b2  LEA RAX,[0x102004]                   ; "Calling bad()..."
001012b9  MOV RDI,RAX
001012bc  CALL 0x001012e1                      ; printLine(...)
001012c1  MOV EAX,0x0
001012c6  CALL 0x001011f9                      ; bad()
001012cb  LEA RAX,[0x102015]                   ; "Finished bad()"
001012d2  MOV RDI,RAX
001012d5  CALL 0x001012e1                      ; printLine(...)
001012da  MOV EAX,0x0
001012df  LEAVE
001012e0  RET

;==============================================================
; FUN_001012e1  ->  printLine(const char*)   [puts]
;==============================================================
001012e1  PUSH RBP
001012e2  MOV RBP,RSP
001012e5  SUB RSP,0x10
001012e9  MOV qword ptr [RBP + -0x8],RDI
001012ed  CMP qword ptr [RBP + -0x8],0x0
001012f2  JZ 0x00101300
001012f4  MOV RAX,qword ptr [RBP + -0x8]
001012f8  MOV RDI,RAX
001012fb  CALL 0x00101040                      ; puts
00101300  NOP
00101301  LEAVE
00101302  RET

;==============================================================
; FUN_00101303  ->  printWLine(const wchar_t*)  [wprintf L"%ls\n" @0x102024]
;==============================================================
00101303  PUSH RBP
00101304  MOV RBP,RSP
00101307  SUB RSP,0x10
0010130b  MOV qword ptr [RBP + -0x8],RDI
0010130f  CMP qword ptr [RBP + -0x8],0x0
00101314  JZ 0x00101331
00101316  MOV RAX,qword ptr [RBP + -0x8]
0010131a  MOV RSI,RAX
0010131d  LEA RAX,[0x102024]
00101324  MOV RDI,RAX
00101327  MOV EAX,0x0
0010132c  CALL 0x001010b0                      ; wprintf
00101331  NOP
00101332  LEAVE
00101333  RET

;==============================================================
; FUN_00101334  ->  printIntLine(int)   [printf "%d\n" @0x102038]
;==============================================================
00101334  PUSH RBP
00101335  MOV RBP,RSP
00101338  SUB RSP,0x10
0010133c  MOV dword ptr [RBP + -0x4],EDI
0010133f  MOV EAX,dword ptr [RBP + -0x4]
00101342  MOV ESI,EAX
00101344  LEA RAX,[0x102038]
0010134b  MOV RDI,RAX
0010134e  MOV EAX,0x0
00101353  CALL 0x00101060                      ; printf
00101358  NOP
00101359  LEAVE
0010135a  RET

;==============================================================
; FUN_0010135b  ->  printShortLine(short)  [printf "%hd\n" @0x10203c]
;==============================================================
0010135b  PUSH RBP
0010135c  MOV RBP,RSP
0010135f  SUB RSP,0x10
00101363  MOV EAX,EDI
00101365  MOV word ptr [RBP + -0x4],AX
00101369  MOVSX EAX,word ptr [RBP + -0x4]
0010136d  MOV ESI,EAX
0010136f  LEA RAX,[0x10203c]
00101376  MOV RDI,RAX
00101379  MOV EAX,0x0
0010137e  CALL 0x00101060
00101383  NOP
00101384  LEAVE
00101385  RET

;==============================================================
; FUN_00101386  ->  printFloatLine(float)  [printf "%f\n" @0x102041]
;==============================================================
00101386  PUSH RBP
00101387  MOV RBP,RSP
0010138a  SUB RSP,0x10
0010138e  MOVSS dword ptr [RBP + -0x4],XMM0
00101393  PXOR XMM1,XMM1
00101397  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
0010139c  MOVQ RAX,XMM1
001013a1  MOVQ XMM0,RAX
001013a6  LEA RAX,[0x102041]
001013ad  MOV RDI,RAX
001013b0  MOV EAX,0x1
001013b5  CALL 0x00101060
001013ba  NOP
001013bb  LEAVE
001013bc  RET

;==============================================================
; FUN_001013bd  ->  printLongLine(long)  [printf "%ld\n" @0x102045]
;==============================================================
001013bd  PUSH RBP
001013be  MOV RBP,RSP
001013c1  SUB RSP,0x10
001013c5  MOV qword ptr [RBP + -0x8],RDI
001013c9  MOV RAX,qword ptr [RBP + -0x8]
001013cd  MOV RSI,RAX
001013d0  LEA RAX,[0x102045]
001013d7  MOV RDI,RAX
001013da  MOV EAX,0x0
001013df  CALL 0x00101060
001013e4  NOP
001013e5  LEAVE
001013e6  RET

;==============================================================
; FUN_001013e7  ->  printLongLongLine(long long)  [printf "%ld\n" @0x102045]
;==============================================================
001013e7  PUSH RBP
001013e8  MOV RBP,RSP
001013eb  SUB RSP,0x10
001013ef  MOV qword ptr [RBP + -0x8],RDI
001013f3  MOV RAX,qword ptr [RBP + -0x8]
001013f7  MOV RSI,RAX
001013fa  LEA RAX,[0x102045]
00101401  MOV RDI,RAX
00101404  MOV EAX,0x0
00101409  CALL 0x00101060
0010140e  NOP
0010140f  LEAVE
00101410  RET

;==============================================================
; FUN_00101411  ->  printSize_tLine(size_t)  [printf "%zu\n" @0x10204a]
;==============================================================
00101411  PUSH RBP
00101412  MOV RBP,RSP
00101415  SUB RSP,0x10
00101419  MOV qword ptr [RBP + -0x8],RDI
0010141d  MOV RAX,qword ptr [RBP + -0x8]
00101421  MOV RSI,RAX
00101424  LEA RAX,[0x10204a]
0010142b  MOV RDI,RAX
0010142e  MOV EAX,0x0
00101433  CALL 0x00101060
00101438  NOP
00101439  LEAVE
0010143a  RET

;==============================================================
; FUN_0010143b  ->  printHexCharLine(signed char)  [printf "%02x\n" @0x10204f, MOVSX]
;==============================================================
0010143b  PUSH RBP
0010143c  MOV RBP,RSP
0010143f  SUB RSP,0x10
00101443  MOV EAX,EDI
00101445  MOV byte ptr [RBP + -0x4],AL
00101448  MOVSX EAX,byte ptr [RBP + -0x4]
0010144c  MOV ESI,EAX
0010144e  LEA RAX,[0x10204f]
00101455  MOV RDI,RAX
00101458  MOV EAX,0x0
0010145d  CALL 0x00101060
00101462  NOP
00101463  LEAVE
00101464  RET

;==============================================================
; FUN_00101465  ->  printWcharLine(wchar_t)  [printf "%ls\n" @0x102055, {wc,0} buffer]
;==============================================================
00101465  PUSH RBP
00101466  MOV RBP,RSP
00101469  SUB RSP,0x20
0010146d  MOV dword ptr [RBP + -0x14],EDI
00101470  MOV EAX,dword ptr [RBP + -0x14]
00101473  MOV dword ptr [RBP + -0x8],EAX
00101476  MOV dword ptr [RBP + -0x4],0x0
0010147d  LEA RAX,[RBP + -0x8]
00101481  MOV RSI,RAX
00101484  LEA RAX,[0x102055]
0010148b  MOV RDI,RAX
0010148e  MOV EAX,0x0
00101493  CALL 0x00101060
00101498  NOP
00101499  LEAVE
0010149a  RET

;==============================================================
; FUN_0010149b  ->  printUnsignedLine(unsigned)  [printf "%u\n" @0x10205a]
;==============================================================
0010149b  PUSH RBP
0010149c  MOV RBP,RSP
0010149f  SUB RSP,0x10
001014a3  MOV dword ptr [RBP + -0x4],EDI
001014a6  MOV EAX,dword ptr [RBP + -0x4]
001014a9  MOV ESI,EAX
001014ab  LEA RAX,[0x10205a]
001014b2  MOV RDI,RAX
001014b5  MOV EAX,0x0
001014ba  CALL 0x00101060
001014bf  NOP
001014c0  LEAVE
001014c1  RET

;==============================================================
; FUN_001014c2  ->  printHexCharLine(unsigned char)  [printf "%02x\n" @0x10204f, MOVZX]
;==============================================================
001014c2  PUSH RBP
001014c3  MOV RBP,RSP
001014c6  SUB RSP,0x10
001014ca  MOV EAX,EDI
001014cc  MOV byte ptr [RBP + -0x4],AL
001014cf  MOVZX EAX,byte ptr [RBP + -0x4]
001014d3  MOV ESI,EAX
001014d5  LEA RAX,[0x10204f]
001014dc  MOV RDI,RAX
001014df  MOV EAX,0x0
001014e4  CALL 0x00101060
001014e9  NOP
001014ea  LEAVE
001014eb  RET

;==============================================================
; FUN_001014ec  ->  printDoubleLine(double)  [printf "%g\n" @0x10205e]
;==============================================================
001014ec  PUSH RBP
001014ed  MOV RBP,RSP
001014f0  SUB RSP,0x10
001014f4  MOVSD qword ptr [RBP + -0x8],XMM0
001014f9  MOV RAX,qword ptr [RBP + -0x8]
001014fd  MOVQ XMM0,RAX
00101502  LEA RAX,[0x10205e]
00101509  MOV RDI,RAX
0010150c  MOV EAX,0x1
00101511  CALL 0x00101060
00101516  NOP
00101517  LEAVE
00101518  RET

;==============================================================
; FUN_00101519  ->  printStructLine(struct{int a;int b;}*)  [printf "%d -- %d\n" @0x102062]
;==============================================================
00101519  PUSH RBP
0010151a  MOV RBP,RSP
0010151d  SUB RSP,0x10
00101521  MOV qword ptr [RBP + -0x8],RDI
00101525  MOV RAX,qword ptr [RBP + -0x8]
00101529  MOV EDX,dword ptr [RAX + 0x4]       ; b
0010152c  MOV RAX,qword ptr [RBP + -0x8]
00101530  MOV EAX,dword ptr [RAX]             ; a
00101532  MOV ESI,EAX
00101534  LEA RAX,[0x102062]
0010153b  MOV RDI,RAX
0010153e  MOV EAX,0x0
00101543  CALL 0x00101060
00101548  NOP
00101549  LEAVE
0010154a  RET

;==============================================================
; FUN_0010154b  ->  printBytes(const unsigned char*, size_t)
;   loop printf("%02x" @0x10206c) then puts("" @0x102071)
;==============================================================
0010154b  PUSH RBP
0010154c  MOV RBP,RSP
0010154f  SUB RSP,0x20
00101553  MOV qword ptr [RBP + -0x18],RDI
00101557  MOV qword ptr [RBP + -0x20],RSI
0010155b  MOV qword ptr [RBP + -0x8],0x0
00101563  JMP 0x00101591
00101565  MOV RDX,qword ptr [RBP + -0x18]
00101569  MOV RAX,qword ptr [RBP + -0x8]
0010156d  ADD RAX,RDX
00101570  MOVZX EAX,byte ptr [RAX]
00101573  MOVZX EAX,AL
00101576  MOV ESI,EAX
00101578  LEA RAX,[0x10206c]
0010157f  MOV RDI,RAX
00101582  MOV EAX,0x0
00101587  CALL 0x00101060
0010158c  ADD qword ptr [RBP + -0x8],0x1
00101591  MOV RAX,qword ptr [RBP + -0x8]
00101595  CMP RAX,qword ptr [RBP + -0x20]
00101599  JC 0x00101565
0010159b  LEA RAX,[0x102071]
001015a2  MOV RDI,RAX
001015a5  CALL 0x00101040                      ; puts("")
001015aa  NOP
001015ab  LEAVE
001015ac  RET

;==============================================================
; FUN_001015ad  ->  decodeHexChars(char* dst, size_t dstLen, const char* src)
;   sscanf(&src[2i], "%02x" @0x10206c); guarded by isxdigit (__ctype_b_loc & 0x1000)
;==============================================================
001015ad  PUSH RBP
001015ae  MOV RBP,RSP
001015b1  SUB RSP,0x30
001015b5  MOV qword ptr [RBP + -0x18],RDI      ; dst
001015b9  MOV qword ptr [RBP + -0x20],RSI      ; dstLen
001015bd  MOV qword ptr [RBP + -0x28],RDX      ; src
001015c1  MOV qword ptr [RBP + -0x8],0x0       ; i = 0
001015c9  JMP 0x00101610
001015cb  MOV RAX,qword ptr [RBP + -0x8]
001015cf  LEA RDX,[RAX + RAX*0x1]              ; 2*i
001015d3  MOV RAX,qword ptr [RBP + -0x28]
001015d7  LEA RCX,[RDX + RAX*0x1]              ; &src[2i]
001015db  LEA RAX,[RBP + -0xc]
001015df  MOV RDX,RAX
001015e2  LEA RAX,[0x10206c]                   ; "%02x"
001015e9  MOV RSI,RAX
001015ec  MOV RDI,RCX
001015ef  MOV EAX,0x0
001015f4  CALL 0x001010c0                      ; __isoc99_sscanf
001015f9  MOV ECX,dword ptr [RBP + -0xc]
001015fc  MOV RDX,qword ptr [RBP + -0x18]
00101600  MOV RAX,qword ptr [RBP + -0x8]
00101604  ADD RAX,RDX
00101607  MOV EDX,ECX
00101609  MOV byte ptr [RAX],DL                ; dst[i] = (char)temp
0010160b  ADD qword ptr [RBP + -0x8],0x1
00101610  MOV RAX,qword ptr [RBP + -0x8]
00101614  CMP RAX,qword ptr [RBP + -0x20]
00101618  JNC 0x00101687                        ; i >= dstLen -> done
0010161a  CALL 0x001010f0                      ; __ctype_b_loc
0010161f  MOV RAX,qword ptr [RAX]
00101622  MOV RDX,qword ptr [RBP + -0x8]
00101626  LEA RCX,[RDX + RDX*0x1]
0010162a  MOV RDX,qword ptr [RBP + -0x28]
0010162e  ADD RDX,RCX
00101631  MOVZX EDX,byte ptr [RDX]             ; src[2i]
00101634  MOVSX RDX,DL
00101638  ADD RDX,RDX
0010163b  ADD RAX,RDX
0010163e  MOVZX EAX,word ptr [RAX]
00101641  MOVZX EAX,AX
00101644  AND EAX,0x1000                       ; _ISxdigit
00101649  TEST EAX,EAX
0010164b  JZ 0x00101687
0010164d  CALL 0x001010f0
00101652  MOV RAX,qword ptr [RAX]
00101655  MOV RDX,qword ptr [RBP + -0x8]
00101659  ADD RDX,RDX
0010165c  LEA RCX,[RDX + 0x1]
00101660  MOV RDX,qword ptr [RBP + -0x28]
00101664  ADD RDX,RCX
00101667  MOVZX EDX,byte ptr [RDX]             ; src[2i+1]
0010166a  MOVSX RDX,DL
0010166e  ADD RDX,RDX
00101671  ADD RAX,RDX
00101674  MOVZX EAX,word ptr [RAX]
00101677  MOVZX EAX,AX
0010167a  AND EAX,0x1000
0010167f  TEST EAX,EAX
00101681  JNZ 0x001015cb
00101687  MOV RAX,qword ptr [RBP + -0x8]       ; return i
0010168b  LEAVE
0010168c  RET

;==============================================================
; FUN_0010168d  ->  decodeHexWChars(wchar_t* dst, size_t dstLen, const wchar_t* src)
;   swscanf(&src[2i], L"%02x" @0x102074); guarded by iswxdigit
;==============================================================
0010168d  PUSH RBP
0010168e  MOV RBP,RSP
00101691  SUB RSP,0x30
00101695  MOV qword ptr [RBP + -0x18],RDI      ; dst
00101699  MOV qword ptr [RBP + -0x20],RSI      ; dstLen
0010169d  MOV qword ptr [RBP + -0x28],RDX      ; src
001016a1  MOV qword ptr [RBP + -0x8],0x0       ; i = 0
001016a9  JMP 0x001016f4
001016ab  MOV RAX,qword ptr [RBP + -0x8]
001016af  LEA RDX,[RAX*0x8]                    ; 2 wchars * 4 bytes = 8*i
001016b7  MOV RAX,qword ptr [RBP + -0x28]
001016bb  LEA RCX,[RDX + RAX*0x1]
001016bf  LEA RAX,[RBP + -0xc]
001016c3  MOV RDX,RAX
001016c6  LEA RAX,[0x102074]                   ; L"%02x"
001016cd  MOV RSI,RAX
001016d0  MOV RDI,RCX
001016d3  MOV EAX,0x0
001016d8  CALL 0x00101080                      ; __isoc99_swscanf
001016dd  MOV ECX,dword ptr [RBP + -0xc]
001016e0  MOV RDX,qword ptr [RBP + -0x18]
001016e4  MOV RAX,qword ptr [RBP + -0x8]
001016e8  ADD RAX,RDX
001016eb  MOV EDX,ECX
001016ed  MOV byte ptr [RAX],DL
001016ef  ADD qword ptr [RBP + -0x8],0x1
001016f4  MOV RAX,qword ptr [RBP + -0x8]
001016f8  CMP RAX,qword ptr [RBP + -0x20]
001016fc  JNC 0x00101742
001016fe  MOV RAX,qword ptr [RBP + -0x8]
00101702  LEA RDX,[RAX*0x8]
0010170a  MOV RAX,qword ptr [RBP + -0x28]
0010170e  ADD RAX,RDX
00101711  MOV EAX,dword ptr [RAX]             ; src[2i]
00101713  MOV EDI,EAX
00101715  CALL 0x00101050                      ; iswxdigit
0010171a  TEST EAX,EAX
0010171c  JZ 0x00101742
0010171e  MOV RAX,qword ptr [RBP + -0x8]
00101722  SHL RAX,0x3
00101726  LEA RDX,[RAX + 0x4]
0010172a  MOV RAX,qword ptr [RBP + -0x28]
0010172e  ADD RAX,RDX
00101731  MOV EAX,dword ptr [RAX]             ; src[2i+1]
00101733  MOV EDI,EAX
00101735  CALL 0x00101050                      ; iswxdigit
0010173a  TEST EAX,EAX
0010173c  JNZ 0x001016ab
00101742  MOV RAX,qword ptr [RBP + -0x8]       ; return i
00101746  LEAVE
00101747  RET

;==============================================================
; FUN_00101748  ->  globalReturnsTrue()  { return 1; }
;==============================================================
00101748  PUSH RBP
00101749  MOV RBP,RSP
0010174c  MOV EAX,0x1
00101751  POP RBP
00101752  RET

;==============================================================
; FUN_00101753  ->  globalReturnsFalse()  { return 0; }
;==============================================================
00101753  PUSH RBP
00101754  MOV RBP,RSP
00101757  MOV EAX,0x0
0010175c  POP RBP
0010175d  RET

;==============================================================
; FUN_0010175e  ->  globalReturnsTrueOrFalse()  { return rand() % 2; }
;==============================================================
0010175e  PUSH RBP
0010175f  MOV RBP,RSP
00101762  CALL 0x001010e0                      ; rand
00101767  MOV EDX,EAX
00101769  MOV EAX,EDX
0010176b  SAR EAX,0x1f
0010176e  SHR EAX,0x1f
00101771  ADD EDX,EAX
00101773  AND EDX,0x1
00101776  SUB EDX,EAX
00101778  MOV EAX,EDX
0010177a  POP RBP
0010177b  RET

;==============================================================
; Empty application stubs (identical bytes 55 48 89 e5 90 5d c3 =
;   push rbp; mov rbp,rsp; nop; pop rbp; ret).  18 functions, uncalled.
;   Addresses: 0x10177c, 0x101783, 0x10178a, 0x101791, 0x101798,
;   0x10179f, 0x1017a6, 0x1017ad, 0x1017b4, 0x1017bb, 0x1017c2,
;   0x1017c9, 0x1017d0, 0x1017d7, 0x1017de, 0x1017e5, 0x1017ec, 0x1017f3
; Representative body (0x10177c):
;==============================================================
0010177c  PUSH RBP
0010177d  MOV RBP,RSP
00101780  NOP
00101781  POP RBP
00101782  RET
; (0x101783 .. 0x1017f3 are byte-for-byte identical, confirmed via read_memory)

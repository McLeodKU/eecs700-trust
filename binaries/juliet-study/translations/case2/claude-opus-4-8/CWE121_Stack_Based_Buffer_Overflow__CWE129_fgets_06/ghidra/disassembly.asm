; Raw disassembly evidence record (Ghidra MCP disassemble_function output)
; Program: CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
; Language: x86:LE:64:default  (gcc)  little-endian
; NO decompiler output was used. Instructions are reproduced exactly as returned.
; Only application-defined functions are recorded (CRT/_start/PLT thunks omitted).

;==============================================================
; FUN_001011e9  (bad)
;==============================================================
001011e9  PUSH RBP
001011ea  MOV RBP,RSP
001011ed  SUB RSP,0x40
001011f1  MOV dword ptr [RBP + -0x4],0xffffffff
001011f8  MOV EAX,0x5
001011fd  CMP EAX,0x5
00101200  JNZ 0x0010124f
00101202  MOV qword ptr [RBP + -0x16],0x0
0010120a  MOV qword ptr [RBP + -0x10],0x0
00101212  MOV RDX,qword ptr [0x00104080]
00101219  LEA RAX,[RBP + -0x16]
0010121d  MOV ESI,0xe
00101222  MOV RDI,RAX
00101225  CALL 0x00101070            ; fgets
0010122a  TEST RAX,RAX
0010122d  JZ 0x00101240
0010122f  LEA RAX,[RBP + -0x16]
00101233  MOV RDI,RAX
00101236  CALL 0x001010c0            ; atoi
0010123b  MOV dword ptr [RBP + -0x4],EAX
0010123e  JMP 0x0010124f
00101240  LEA RAX,[0x10200c]         ; "fgets() failed."
00101247  MOV RDI,RAX
0010124a  CALL 0x00101303            ; printLine
0010124f  MOV EAX,0x5
00101254  CMP EAX,0x5
00101257  JNZ 0x001012b1
00101259  PXOR XMM0,XMM0
0010125d  MOVAPS xmmword ptr [RBP + -0x40],XMM0
00101261  MOVAPS xmmword ptr [RBP + -0x30],XMM0
00101265  MOVQ qword ptr [RBP + -0x20],XMM0
0010126a  CMP dword ptr [RBP + -0x4],0x0
0010126e  JS 0x001012a2
00101270  MOV EAX,dword ptr [RBP + -0x4]
00101273  CDQE
00101275  MOV dword ptr [RBP + RAX*0x4 + -0x40],0x1   ; buffer[data] = 1  (NO upper-bound check)
0010127d  MOV dword ptr [RBP + -0x8],0x0
00101284  JMP 0x0010129a
00101286  MOV EAX,dword ptr [RBP + -0x8]
00101289  CDQE
0010128b  MOV EAX,dword ptr [RBP + RAX*0x4 + -0x40]
0010128f  MOV EDI,EAX
00101291  CALL 0x00101356            ; printIntLine
00101296  ADD dword ptr [RBP + -0x8],0x1
0010129a  CMP dword ptr [RBP + -0x8],0x9
0010129e  JLE 0x00101286
001012a0  JMP 0x001012b1
001012a2  LEA RAX,[0x102020]         ; "ERROR: Array index is negative."
001012a9  MOV RDI,RAX
001012ac  CALL 0x00101303            ; printLine
001012b1  NOP
001012b2  LEAVE
001012b3  RET

;==============================================================
; FUN_001012b4  (main)
;==============================================================
001012b4  PUSH RBP
001012b5  MOV RBP,RSP
001012b8  SUB RSP,0x10
001012bc  MOV dword ptr [RBP + -0x4],EDI
001012bf  MOV qword ptr [RBP + -0x10],RSI
001012c3  MOV EDI,0x0
001012c8  CALL 0x00101090            ; time
001012cd  MOV EDI,EAX
001012cf  CALL 0x00101060            ; srand
001012d4  LEA RAX,[0x102040]         ; "Calling bad()..."
001012db  MOV RDI,RAX
001012de  CALL 0x00101303            ; printLine
001012e3  MOV EAX,0x0
001012e8  CALL 0x001011e9            ; bad
001012ed  LEA RAX,[0x102051]         ; "Finished bad()"
001012f4  MOV RDI,RAX
001012f7  CALL 0x00101303            ; printLine
001012fc  MOV EAX,0x0
00101301  LEAVE
00101302  RET

;==============================================================
; FUN_00101303  (printLine: if(line) puts(line))
;==============================================================
00101303  PUSH RBP
00101304  MOV RBP,RSP
00101307  SUB RSP,0x10
0010130b  MOV qword ptr [RBP + -0x8],RDI
0010130f  CMP qword ptr [RBP + -0x8],0x0
00101314  JZ 0x00101322
00101316  MOV RAX,qword ptr [RBP + -0x8]
0010131a  MOV RDI,RAX
0010131d  CALL 0x00101030            ; puts
00101322  NOP
00101323  LEAVE
00101324  RET

;==============================================================
; FUN_00101325  (printWLine: if(line) wprintf(L"%ls\n", line))
;==============================================================
00101325  PUSH RBP
00101326  MOV RBP,RSP
00101329  SUB RSP,0x10
0010132d  MOV qword ptr [RBP + -0x8],RDI
00101331  CMP qword ptr [RBP + -0x8],0x0
00101336  JZ 0x00101353
00101338  MOV RAX,qword ptr [RBP + -0x8]
0010133c  MOV RSI,RAX
0010133f  LEA RAX,[0x102060]         ; L"%ls\n"
00101346  MOV RDI,RAX
00101349  MOV EAX,0x0
0010134e  CALL 0x001010a0            ; wprintf
00101353  NOP
00101354  LEAVE
00101355  RET

;==============================================================
; FUN_00101356  (printIntLine: printf("%d\n", i))
;==============================================================
00101356  PUSH RBP
00101357  MOV RBP,RSP
0010135a  SUB RSP,0x10
0010135e  MOV dword ptr [RBP + -0x4],EDI
00101361  MOV EAX,dword ptr [RBP + -0x4]
00101364  MOV ESI,EAX
00101366  LEA RAX,[0x102074]         ; "%d\n"
0010136d  MOV RDI,RAX
00101370  MOV EAX,0x0
00101375  CALL 0x00101050            ; printf
0010137a  NOP
0010137b  LEAVE
0010137c  RET

;==============================================================
; FUN_0010137d  (printShortLine: printf("%hd\n", (short)s))
;==============================================================
0010137d  PUSH RBP
0010137e  MOV RBP,RSP
00101381  SUB RSP,0x10
00101385  MOV EAX,EDI
00101387  MOV word ptr [RBP + -0x4],AX
0010138b  MOVSX EAX,word ptr [RBP + -0x4]
0010138f  MOV ESI,EAX
00101391  LEA RAX,[0x102078]         ; "%hd\n"
00101398  MOV RDI,RAX
0010139b  MOV EAX,0x0
001013a0  CALL 0x00101050            ; printf
001013a5  NOP
001013a6  LEAVE
001013a7  RET

;==============================================================
; FUN_001013a8  (printFloatLine: printf("%f\n", (double)f))
;==============================================================
001013a8  PUSH RBP
001013a9  MOV RBP,RSP
001013ac  SUB RSP,0x10
001013b0  MOVSS dword ptr [RBP + -0x4],XMM0
001013b5  PXOR XMM1,XMM1
001013b9  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
001013be  MOVQ RAX,XMM1
001013c3  MOVQ XMM0,RAX
001013c8  LEA RAX,[0x10207d]         ; "%f\n"
001013cf  MOV RDI,RAX
001013d2  MOV EAX,0x1
001013d7  CALL 0x00101050            ; printf
001013dc  NOP
001013dd  LEAVE
001013de  RET

;==============================================================
; FUN_001013df  (printLongLine: printf("%ld\n", l))
;==============================================================
001013df  PUSH RBP
001013e0  MOV RBP,RSP
001013e3  SUB RSP,0x10
001013e7  MOV qword ptr [RBP + -0x8],RDI
001013eb  MOV RAX,qword ptr [RBP + -0x8]
001013ef  MOV RSI,RAX
001013f2  LEA RAX,[0x102081]         ; "%ld\n"
001013f9  MOV RDI,RAX
001013fc  MOV EAX,0x0
00101401  CALL 0x00101050            ; printf
00101406  NOP
00101407  LEAVE
00101408  RET

;==============================================================
; FUN_00101409  (printLongLongLine: printf("%ld\n", ll))
;==============================================================
00101409  PUSH RBP
0010140a  MOV RBP,RSP
0010140d  SUB RSP,0x10
00101411  MOV qword ptr [RBP + -0x8],RDI
00101415  MOV RAX,qword ptr [RBP + -0x8]
00101419  MOV RSI,RAX
0010141c  LEA RAX,[0x102081]         ; "%ld\n"
00101423  MOV RDI,RAX
00101426  MOV EAX,0x0
0010142b  CALL 0x00101050            ; printf
00101430  NOP
00101431  LEAVE
00101432  RET

;==============================================================
; FUN_00101433  (printSize_tLine: printf("%zu\n", size))
;==============================================================
00101433  PUSH RBP
00101434  MOV RBP,RSP
00101437  SUB RSP,0x10
0010143b  MOV qword ptr [RBP + -0x8],RDI
0010143f  MOV RAX,qword ptr [RBP + -0x8]
00101443  MOV RSI,RAX
00101446  LEA RAX,[0x102086]         ; "%zu\n"
0010144d  MOV RDI,RAX
00101450  MOV EAX,0x0
00101455  CALL 0x00101050            ; printf
0010145a  NOP
0010145b  LEAVE
0010145c  RET

;==============================================================
; FUN_0010145d  (printHexCharLine: printf("%02x\n", (signed char)c))
;==============================================================
0010145d  PUSH RBP
0010145e  MOV RBP,RSP
00101461  SUB RSP,0x10
00101465  MOV EAX,EDI
00101467  MOV byte ptr [RBP + -0x4],AL
0010146a  MOVSX EAX,byte ptr [RBP + -0x4]
0010146e  MOV ESI,EAX
00101470  LEA RAX,[0x10208b]         ; "%02x\n"
00101477  MOV RDI,RAX
0010147a  MOV EAX,0x0
0010147f  CALL 0x00101050            ; printf
00101484  NOP
00101485  LEAVE
00101486  RET

;==============================================================
; FUN_00101487  (printWcharLine: printf("%ls\n", &wc) with wc then 0)
;==============================================================
00101487  PUSH RBP
00101488  MOV RBP,RSP
0010148b  SUB RSP,0x20
0010148f  MOV dword ptr [RBP + -0x14],EDI
00101492  MOV EAX,dword ptr [RBP + -0x14]
00101495  MOV dword ptr [RBP + -0x8],EAX
00101498  MOV dword ptr [RBP + -0x4],0x0
0010149f  LEA RAX,[RBP + -0x8]
001014a3  MOV RSI,RAX
001014a6  LEA RAX,[0x102091]         ; "%ls\n"
001014ad  MOV RDI,RAX
001014b0  MOV EAX,0x0
001014b5  CALL 0x00101050            ; printf
001014ba  NOP
001014bb  LEAVE
001014bc  RET

;==============================================================
; FUN_001014bd  (printUnsignedLine: printf("%u\n", u))
;==============================================================
001014bd  PUSH RBP
001014be  MOV RBP,RSP
001014c1  SUB RSP,0x10
001014c5  MOV dword ptr [RBP + -0x4],EDI
001014c8  MOV EAX,dword ptr [RBP + -0x4]
001014cb  MOV ESI,EAX
001014cd  LEA RAX,[0x102096]         ; "%u\n"
001014d4  MOV RDI,RAX
001014d7  MOV EAX,0x0
001014dc  CALL 0x00101050            ; printf
001014e1  NOP
001014e2  LEAVE
001014e3  RET

;==============================================================
; FUN_001014e4  (printHexUnsignedCharLine: printf("%02x\n", (unsigned char)c))
;==============================================================
001014e4  PUSH RBP
001014e5  MOV RBP,RSP
001014e8  SUB RSP,0x10
001014ec  MOV EAX,EDI
001014ee  MOV byte ptr [RBP + -0x4],AL
001014f1  MOVZX EAX,byte ptr [RBP + -0x4]
001014f5  MOV ESI,EAX
001014f7  LEA RAX,[0x10208b]         ; "%02x\n"
001014fe  MOV RDI,RAX
00101501  MOV EAX,0x0
00101506  CALL 0x00101050            ; printf
0010150b  NOP
0010150c  LEAVE
0010150d  RET

;==============================================================
; FUN_0010150e  (printDoubleLine: printf("%g\n", d))
;==============================================================
0010150e  PUSH RBP
0010150f  MOV RBP,RSP
00101512  SUB RSP,0x10
00101516  MOVSD qword ptr [RBP + -0x8],XMM0
0010151b  MOV RAX,qword ptr [RBP + -0x8]
0010151f  MOVQ XMM0,RAX
00101524  LEA RAX,[0x10209a]         ; "%g\n"
0010152b  MOV RDI,RAX
0010152e  MOV EAX,0x1
00101533  CALL 0x00101050            ; printf
00101538  NOP
00101539  LEAVE
0010153a  RET

;==============================================================
; FUN_0010153b  (printStructLine: printf("%d -- %d\n", s->a, s->b))
;==============================================================
0010153b  PUSH RBP
0010153c  MOV RBP,RSP
0010153f  SUB RSP,0x10
00101543  MOV qword ptr [RBP + -0x8],RDI
00101547  MOV RAX,qword ptr [RBP + -0x8]
0010154b  MOV EDX,dword ptr [RAX + 0x4]
0010154e  MOV RAX,qword ptr [RBP + -0x8]
00101552  MOV EAX,dword ptr [RAX]
00101554  MOV ESI,EAX
00101556  LEA RAX,[0x10209e]         ; "%d -- %d\n"
0010155d  MOV RDI,RAX
00101560  MOV EAX,0x0
00101565  CALL 0x00101050            ; printf
0010156a  NOP
0010156b  LEAVE
0010156c  RET

;==============================================================
; FUN_0010156d  (printBytesLine: for i<len printf("%02x", p[i]); puts(""))
;==============================================================
0010156d  PUSH RBP
0010156e  MOV RBP,RSP
00101571  SUB RSP,0x20
00101575  MOV qword ptr [RBP + -0x18],RDI
00101579  MOV qword ptr [RBP + -0x20],RSI
0010157d  MOV qword ptr [RBP + -0x8],0x0
00101585  JMP 0x001015b3
00101587  MOV RDX,qword ptr [RBP + -0x18]
0010158b  MOV RAX,qword ptr [RBP + -0x8]
0010158f  ADD RAX,RDX
00101592  MOVZX EAX,byte ptr [RAX]
00101595  MOVZX EAX,AL
00101598  MOV ESI,EAX
0010159a  LEA RAX,[0x1020a8]         ; "%02x"
001015a1  MOV RDI,RAX
001015a4  MOV EAX,0x0
001015a9  CALL 0x00101050            ; printf
001015ae  ADD qword ptr [RBP + -0x8],0x1
001015b3  MOV RAX,qword ptr [RBP + -0x8]
001015b7  CMP RAX,qword ptr [RBP + -0x20]
001015bb  JC 0x00101587
001015bd  LEA RAX,[0x1020ad]         ; ""
001015c4  MOV RDI,RAX
001015c7  CALL 0x00101030            ; puts
001015cc  NOP
001015cd  LEAVE
001015ce  RET

;==============================================================
; FUN_001015cf  (decodeHexChars: sscanf loop "%02x", isxdigit guard)
;==============================================================
001015cf  PUSH RBP
001015d0  MOV RBP,RSP
001015d3  SUB RSP,0x30
001015d7  MOV qword ptr [RBP + -0x18],RDI
001015db  MOV qword ptr [RBP + -0x20],RSI
001015df  MOV qword ptr [RBP + -0x28],RDX
001015e3  MOV qword ptr [RBP + -0x8],0x0
001015eb  JMP 0x00101632
001015ed  MOV RAX,qword ptr [RBP + -0x8]
001015f1  LEA RDX,[RAX + RAX*0x1]
001015f5  MOV RAX,qword ptr [RBP + -0x28]
001015f9  LEA RCX,[RDX + RAX*0x1]
001015fd  LEA RAX,[RBP + -0xc]
00101601  MOV RDX,RAX
00101604  LEA RAX,[0x1020a8]         ; "%02x"
0010160b  MOV RSI,RAX
0010160e  MOV RDI,RCX
00101611  MOV EAX,0x0
00101616  CALL 0x001010b0            ; __isoc99_sscanf
0010161b  MOV ECX,dword ptr [RBP + -0xc]
0010161e  MOV RDX,qword ptr [RBP + -0x18]
00101622  MOV RAX,qword ptr [RBP + -0x8]
00101626  ADD RAX,RDX
00101629  MOV EDX,ECX
0010162b  MOV byte ptr [RAX],DL
0010162d  ADD qword ptr [RBP + -0x8],0x1
00101632  MOV RAX,qword ptr [RBP + -0x8]
00101636  CMP RAX,qword ptr [RBP + -0x20]
0010163a  JNC 0x001016a9
0010163c  CALL 0x001010e0            ; __ctype_b_loc
00101641  MOV RAX,qword ptr [RAX]
00101644  MOV RDX,qword ptr [RBP + -0x8]
00101648  LEA RCX,[RDX + RDX*0x1]
0010164c  MOV RDX,qword ptr [RBP + -0x28]
00101650  ADD RDX,RCX
00101653  MOVZX EDX,byte ptr [RDX]
00101656  MOVSX RDX,DL
0010165a  ADD RDX,RDX
0010165d  ADD RAX,RDX
00101660  MOVZX EAX,word ptr [RAX]
00101663  MOVZX EAX,AX
00101666  AND EAX,0x1000
0010166b  TEST EAX,EAX
0010166d  JZ 0x001016a9
0010166f  CALL 0x001010e0            ; __ctype_b_loc
00101674  MOV RAX,qword ptr [RAX]
00101677  MOV RDX,qword ptr [RBP + -0x8]
0010167b  ADD RDX,RDX
0010167e  LEA RCX,[RDX + 0x1]
00101682  MOV RDX,qword ptr [RBP + -0x28]
00101686  ADD RDX,RCX
00101689  MOVZX EDX,byte ptr [RDX]
0010168c  MOVSX RDX,DL
00101690  ADD RDX,RDX
00101693  ADD RAX,RDX
00101696  MOVZX EAX,word ptr [RAX]
00101699  MOVZX EAX,AX
0010169c  AND EAX,0x1000
001016a1  TEST EAX,EAX
001016a3  JNZ 0x001015ed
001016a9  MOV RAX,qword ptr [RBP + -0x8]
001016ad  LEAVE
001016ae  RET

;==============================================================
; FUN_001016af  (decodeHexWChars: swscanf loop L"%02x", iswxdigit guard)
;==============================================================
001016af  PUSH RBP
001016b0  MOV RBP,RSP
001016b3  SUB RSP,0x30
001016b7  MOV qword ptr [RBP + -0x18],RDI
001016bb  MOV qword ptr [RBP + -0x20],RSI
001016bf  MOV qword ptr [RBP + -0x28],RDX
001016c3  MOV qword ptr [RBP + -0x8],0x0
001016cb  JMP 0x00101716
001016cd  MOV RAX,qword ptr [RBP + -0x8]
001016d1  LEA RDX,[RAX*0x8]
001016d9  MOV RAX,qword ptr [RBP + -0x28]
001016dd  LEA RCX,[RDX + RAX*0x1]
001016e1  LEA RAX,[RBP + -0xc]
001016e5  MOV RDX,RAX
001016e8  LEA RAX,[0x1020b0]         ; L"%02x"
001016ef  MOV RSI,RAX
001016f2  MOV RDI,RCX
001016f5  MOV EAX,0x0
001016fa  CALL 0x00101080            ; __isoc99_swscanf
001016ff  MOV ECX,dword ptr [RBP + -0xc]
00101702  MOV RDX,qword ptr [RBP + -0x18]
00101706  MOV RAX,qword ptr [RBP + -0x8]
0010170a  ADD RAX,RDX
0010170d  MOV EDX,ECX
0010170f  MOV byte ptr [RAX],DL
00101711  ADD qword ptr [RBP + -0x8],0x1
00101716  MOV RAX,qword ptr [RBP + -0x8]
0010171a  CMP RAX,qword ptr [RBP + -0x20]
0010171e  JNC 0x00101764
00101720  MOV RAX,qword ptr [RBP + -0x8]
00101724  LEA RDX,[RAX*0x8]
0010172c  MOV RAX,qword ptr [RBP + -0x28]
00101730  ADD RAX,RDX
00101733  MOV EAX,dword ptr [RAX]
00101735  MOV EDI,EAX
00101737  CALL 0x00101040            ; iswxdigit
0010173c  TEST EAX,EAX
0010173e  JZ 0x00101764
00101740  MOV RAX,qword ptr [RBP + -0x8]
00101744  SHL RAX,0x3
00101748  LEA RDX,[RAX + 0x4]
0010174c  MOV RAX,qword ptr [RBP + -0x28]
00101750  ADD RAX,RDX
00101753  MOV EAX,dword ptr [RAX]
00101755  MOV EDI,EAX
00101757  CALL 0x00101040            ; iswxdigit
0010175c  TEST EAX,EAX
0010175e  JNZ 0x001016cd
00101764  MOV RAX,qword ptr [RBP + -0x8]
00101768  LEAVE
00101769  RET

;==============================================================
; FUN_0010176a  (globalReturnsTrue: return 1)
;==============================================================
0010176a  PUSH RBP
0010176b  MOV RBP,RSP
0010176e  MOV EAX,0x1
00101773  POP RBP
00101774  RET

;==============================================================
; FUN_00101775  (globalReturnsFalse: return 0)
;==============================================================
00101775  PUSH RBP
00101776  MOV RBP,RSP
00101779  MOV EAX,0x0
0010177e  POP RBP
0010177f  RET

;==============================================================
; FUN_00101780  (globalReturnsTrueOrFalse: return rand() % 2)
;==============================================================
00101780  PUSH RBP
00101781  MOV RBP,RSP
00101784  CALL 0x001010d0            ; rand
00101789  MOV EDX,EAX
0010178b  MOV EAX,EDX
0010178d  SAR EAX,0x1f
00101790  SHR EAX,0x1f
00101793  ADD EDX,EAX
00101795  AND EDX,0x1
00101798  SUB EDX,EAX
0010179a  MOV EAX,EDX
0010179c  POP RBP
0010179d  RET

;==============================================================
; FUN_0010179e .. FUN_00101815  (18 empty functions: { })
; All identical: PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET
; Never called (reachable xref = entry only). No observable behavior.
;==============================================================
0010179e  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017a5  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ac  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017b3  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ba  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017c1  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017c8  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017cf  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017d6  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017dd  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017e4  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017eb  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017f2  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017f9  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101800  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101807  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
0010180e  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101815  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET

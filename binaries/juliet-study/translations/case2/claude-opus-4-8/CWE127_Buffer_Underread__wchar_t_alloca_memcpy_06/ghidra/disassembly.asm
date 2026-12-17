; Raw disassembly evidence record (Ghidra MCP disassemble_function output, verbatim)
; Program: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06
; Format: ELF x86:LE:64 (gcc). Image base 0x00100000.
; NO decompiler output was used. Only disassemble_function / list_strings / find_functions
; / get_entry_points / get_metadata were called.
; Only application-defined functions are recorded (CRT/startup scaffolding and PLT thunks
; are excluded as non-application).

;=============================================================
; FUN_001011e9  (main->"bad")   addr 001011e9
;=============================================================
001011e9  PUSH RBP
001011ea  MOV RBP,RSP
001011ed  SUB RSP,0x1a0
001011f4  MOV EAX,0x10
001011f9  SUB RAX,0x1
001011fd  ADD RAX,0x198
00101203  MOV ECX,0x10
00101208  MOV EDX,0x0
0010120d  DIV RCX
00101210  IMUL RAX,RAX,0x10
00101214  SUB RSP,RAX
00101217  MOV RAX,RSP
0010121a  ADD RAX,0xf
0010121e  SHR RAX,0x4
00101222  SHL RAX,0x4
00101226  MOV qword ptr [RBP + -0x10],RAX
0010122a  MOV RAX,qword ptr [RBP + -0x10]
0010122e  MOV EDX,0x63
00101233  MOV ESI,0x41
00101238  MOV RDI,RAX
0010123b  CALL 0x00101060            ; wmemset
00101240  MOV RAX,qword ptr [RBP + -0x10]
00101244  ADD RAX,0x18c
0010124a  MOV dword ptr [RAX],0x0
00101250  MOV EAX,0x5
00101255  CMP EAX,0x5
00101258  JNZ 0x00101266
0010125a  MOV RAX,qword ptr [RBP + -0x10]
0010125e  SUB RAX,0x20
00101262  MOV qword ptr [RBP + -0x8],RAX
00101266  LEA RAX,[RBP + -0x1a0]
0010126d  MOV EDX,0x63
00101272  MOV ESI,0x43
00101277  MOV RDI,RAX
0010127a  CALL 0x00101060            ; wmemset
0010127f  MOV dword ptr [RBP + -0x14],0x0
00101286  MOV RCX,qword ptr [RBP + -0x8]
0010128a  LEA RAX,[RBP + -0x1a0]
00101291  MOV EDX,0x190
00101296  MOV RSI,RCX
00101299  MOV RDI,RAX
0010129c  CALL 0x00101090            ; memcpy
001012a1  MOV dword ptr [RBP + -0x14],0x0
001012a8  LEA RAX,[RBP + -0x1a0]
001012af  MOV RDI,RAX
001012b2  CALL 0x0010132b            ; printWLine
001012b7  NOP
001012b8  LEAVE
001012b9  RET

;=============================================================
; FUN_001012ba  (main)   addr 001012ba
;=============================================================
001012ba  PUSH RBP
001012bb  MOV RBP,RSP
001012be  SUB RSP,0x10
001012c2  MOV dword ptr [RBP + -0x4],EDI
001012c5  MOV qword ptr [RBP + -0x10],RSI
001012c9  MOV EDI,0x0
001012ce  CALL 0x001010a0            ; time
001012d3  MOV EDI,EAX
001012d5  CALL 0x00101070            ; srand
001012da  LEA RAX,[0x102008]         ; "Calling bad()..."
001012e1  MOV RDI,RAX
001012e4  CALL 0x00101309            ; printLine
001012e9  MOV EAX,0x0
001012ee  CALL 0x001011e9            ; bad
001012f3  LEA RAX,[0x102019]         ; "Finished bad()"
001012fa  MOV RDI,RAX
001012fd  CALL 0x00101309            ; printLine
00101302  MOV EAX,0x0
00101307  LEAVE
00101308  RET

;=============================================================
; FUN_00101309  (printLine)   addr 00101309
;=============================================================
00101309  PUSH RBP
0010130a  MOV RBP,RSP
0010130d  SUB RSP,0x10
00101311  MOV qword ptr [RBP + -0x8],RDI
00101315  CMP qword ptr [RBP + -0x8],0x0
0010131a  JZ 0x00101328
0010131c  MOV RAX,qword ptr [RBP + -0x8]
00101320  MOV RDI,RAX
00101323  CALL 0x00101030            ; puts
00101328  NOP
00101329  LEAVE
0010132a  RET

;=============================================================
; FUN_0010132b  (printWLine)   addr 0010132b
;=============================================================
0010132b  PUSH RBP
0010132c  MOV RBP,RSP
0010132f  SUB RSP,0x10
00101333  MOV qword ptr [RBP + -0x8],RDI
00101337  CMP qword ptr [RBP + -0x8],0x0
0010133c  JZ 0x00101359
0010133e  MOV RAX,qword ptr [RBP + -0x8]
00101342  MOV RSI,RAX
00101345  LEA RAX,[0x102028]         ; wide fmt L"%ls\n"
0010134c  MOV RDI,RAX
0010134f  MOV EAX,0x0
00101354  CALL 0x001010b0            ; wprintf
00101359  NOP
0010135a  LEAVE
0010135b  RET

;=============================================================
; FUN_0010135c  (printIntLine)   addr 0010135c
;=============================================================
0010135c  PUSH RBP
0010135d  MOV RBP,RSP
00101360  SUB RSP,0x10
00101364  MOV dword ptr [RBP + -0x4],EDI
00101367  MOV EAX,dword ptr [RBP + -0x4]
0010136a  MOV ESI,EAX
0010136c  LEA RAX,[0x10203c]         ; "%d\n"
00101373  MOV RDI,RAX
00101376  MOV EAX,0x0
0010137b  CALL 0x00101050            ; printf
00101380  NOP
00101381  LEAVE
00101382  RET

;=============================================================
; FUN_00101383  (printShortLine)   addr 00101383
;=============================================================
00101383  PUSH RBP
00101384  MOV RBP,RSP
00101387  SUB RSP,0x10
0010138b  MOV EAX,EDI
0010138d  MOV word ptr [RBP + -0x4],AX
00101391  MOVSX EAX,word ptr [RBP + -0x4]
00101395  MOV ESI,EAX
00101397  LEA RAX,[0x102040]         ; "%d\n"
0010139e  MOV RDI,RAX
001013a1  MOV EAX,0x0
001013a6  CALL 0x00101050            ; printf
001013ab  NOP
001013ac  LEAVE
001013ad  RET

;=============================================================
; FUN_001013ae  (printFloatLine)   addr 001013ae
;=============================================================
001013ae  PUSH RBP
001013af  MOV RBP,RSP
001013b2  SUB RSP,0x10
001013b6  MOVSS dword ptr [RBP + -0x4],XMM0
001013bb  PXOR XMM1,XMM1
001013bf  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
001013c4  MOVQ RAX,XMM1
001013c9  MOVQ XMM0,RAX
001013ce  LEA RAX,[0x102045]         ; "%f\n"
001013d5  MOV RDI,RAX
001013d8  MOV EAX,0x1
001013dd  CALL 0x00101050            ; printf
001013e2  NOP
001013e3  LEAVE
001013e4  RET

;=============================================================
; FUN_001013e5  (printLongLine)   addr 001013e5
;=============================================================
001013e5  PUSH RBP
001013e6  MOV RBP,RSP
001013e9  SUB RSP,0x10
001013ed  MOV qword ptr [RBP + -0x8],RDI
001013f1  MOV RAX,qword ptr [RBP + -0x8]
001013f5  MOV RSI,RAX
001013f8  LEA RAX,[0x102049]         ; "%ld\n"
001013ff  MOV RDI,RAX
00101402  MOV EAX,0x0
00101407  CALL 0x00101050            ; printf
0010140c  NOP
0010140d  LEAVE
0010140e  RET

;=============================================================
; FUN_0010140f  (printLongLongLine)   addr 0010140f
;=============================================================
0010140f  PUSH RBP
00101410  MOV RBP,RSP
00101413  SUB RSP,0x10
00101417  MOV qword ptr [RBP + -0x8],RDI
0010141b  MOV RAX,qword ptr [RBP + -0x8]
0010141f  MOV RSI,RAX
00101422  LEA RAX,[0x102049]         ; "%ld\n"
00101429  MOV RDI,RAX
0010142c  MOV EAX,0x0
00101431  CALL 0x00101050            ; printf
00101436  NOP
00101437  LEAVE
00101438  RET

;=============================================================
; FUN_00101439  (printLongLine variant / "%lld")   addr 00101439
;=============================================================
00101439  PUSH RBP
0010143a  MOV RBP,RSP
0010143d  SUB RSP,0x10
00101441  MOV qword ptr [RBP + -0x8],RDI
00101445  MOV RAX,qword ptr [RBP + -0x8]
00101449  MOV RSI,RAX
0010144c  LEA RAX,[0x10204e]         ; "%lld\n"
00101453  MOV RDI,RAX
00101456  MOV EAX,0x0
0010145b  CALL 0x00101050            ; printf
00101460  NOP
00101461  LEAVE
00101462  RET

;=============================================================
; FUN_00101463  (printHexCharLine, signed char)   addr 00101463
;=============================================================
00101463  PUSH RBP
00101464  MOV RBP,RSP
00101467  SUB RSP,0x10
0010146b  MOV EAX,EDI
0010146d  MOV byte ptr [RBP + -0x4],AL
00101470  MOVSX EAX,byte ptr [RBP + -0x4]
00101474  MOV ESI,EAX
00101476  LEA RAX,[0x102053]         ; "%02x\n"
0010147d  MOV RDI,RAX
00101480  MOV EAX,0x0
00101485  CALL 0x00101050            ; printf
0010148a  NOP
0010148b  LEAVE
0010148c  RET

;=============================================================
; FUN_0010148d  (printHexUnsignedCharLine-style)   addr 0010148d
;=============================================================
0010148d  PUSH RBP
0010148e  MOV RBP,RSP
00101491  SUB RSP,0x20
00101495  MOV dword ptr [RBP + -0x14],EDI
00101498  MOV EAX,dword ptr [RBP + -0x14]
0010149b  MOV dword ptr [RBP + -0x8],EAX
0010149e  MOV dword ptr [RBP + -0x4],0x0
001014a5  LEA RAX,[RBP + -0x8]
001014a9  MOV RSI,RAX
001014ac  LEA RAX,[0x102059]         ; "%p\n"-style
001014b3  MOV RDI,RAX
001014b6  MOV EAX,0x0
001014bb  CALL 0x00101050            ; printf
001014c0  NOP
001014c1  LEAVE
001014c2  RET

;=============================================================
; FUN_001014c3  (printUnsignedLine)   addr 001014c3
;=============================================================
001014c3  PUSH RBP
001014c4  MOV RBP,RSP
001014c7  SUB RSP,0x10
001014cb  MOV dword ptr [RBP + -0x4],EDI
001014ce  MOV EAX,dword ptr [RBP + -0x4]
001014d1  MOV ESI,EAX
001014d3  LEA RAX,[0x10205e]         ; "%u\n"
001014da  MOV RDI,RAX
001014dd  MOV EAX,0x0
001014e2  CALL 0x00101050            ; printf
001014e7  NOP
001014e8  LEAVE
001014e9  RET

;=============================================================
; FUN_001014ea  (printHexCharLine, unsigned char)   addr 001014ea
;=============================================================
001014ea  PUSH RBP
001014eb  MOV RBP,RSP
001014ee  SUB RSP,0x10
001014f2  MOV EAX,EDI
001014f4  MOV byte ptr [RBP + -0x4],AL
001014f7  MOVZX EAX,byte ptr [RBP + -0x4]
001014fb  MOV ESI,EAX
001014fd  LEA RAX,[0x102053]         ; "%02x\n"
00101504  MOV RDI,RAX
00101507  MOV EAX,0x0
0010150c  CALL 0x00101050            ; printf
00101511  NOP
00101512  LEAVE
00101513  RET

;=============================================================
; FUN_00101514  (printDoubleLine)   addr 00101514
;=============================================================
00101514  PUSH RBP
00101515  MOV RBP,RSP
00101518  SUB RSP,0x10
0010151c  MOVSD qword ptr [RBP + -0x8],XMM0
00101521  MOV RAX,qword ptr [RBP + -0x8]
00101525  MOVQ XMM0,RAX
0010152a  LEA RAX,[0x102062]         ; "%g\n"
00101531  MOV RDI,RAX
00101534  MOV EAX,0x1
00101539  CALL 0x00101050            ; printf
0010153e  NOP
0010153f  LEAVE
00101540  RET

;=============================================================
; FUN_00101541  (printStructLine)   addr 00101541
;=============================================================
00101541  PUSH RBP
00101542  MOV RBP,RSP
00101545  SUB RSP,0x10
00101549  MOV qword ptr [RBP + -0x8],RDI
0010154d  MOV RAX,qword ptr [RBP + -0x8]
00101551  MOV EDX,dword ptr [RAX + 0x4]
00101554  MOV RAX,qword ptr [RBP + -0x8]
00101558  MOV EAX,dword ptr [RAX]
0010155a  MOV ESI,EAX
0010155c  LEA RAX,[0x102066]         ; "%d -- %d\n"
00101563  MOV RDI,RAX
00101566  MOV EAX,0x0
0010156b  CALL 0x00101050            ; printf
00101570  NOP
00101571  LEAVE
00101572  RET

;=============================================================
; FUN_00101573  (printBytesLine)   addr 00101573
;=============================================================
00101573  PUSH RBP
00101574  MOV RBP,RSP
00101577  SUB RSP,0x20
0010157b  MOV qword ptr [RBP + -0x18],RDI
0010157f  MOV qword ptr [RBP + -0x20],RSI
00101583  MOV qword ptr [RBP + -0x8],0x0
0010158b  JMP 0x001015b9
0010158d  MOV RDX,qword ptr [RBP + -0x18]
00101591  MOV RAX,qword ptr [RBP + -0x8]
00101595  ADD RAX,RDX
00101598  MOVZX EAX,byte ptr [RAX]
0010159b  MOVZX EAX,AL
0010159e  MOV ESI,EAX
001015a0  LEA RAX,[0x102070]         ; "%02x " (narrow fmt)
001015a7  MOV RDI,RAX
001015aa  MOV EAX,0x0
001015af  CALL 0x00101050            ; printf
001015b4  ADD qword ptr [RBP + -0x8],0x1
001015b9  MOV RAX,qword ptr [RBP + -0x8]
001015bd  CMP RAX,qword ptr [RBP + -0x20]
001015c1  JC 0x0010158d
001015c3  LEA RAX,[0x102075]         ; ""
001015ca  MOV RDI,RAX
001015cd  CALL 0x00101030            ; puts
001015d2  NOP
001015d3  LEAVE
001015d4  RET

;=============================================================
; FUN_001015d5  (decodeHexChars)   addr 001015d5
;=============================================================
001015d5  PUSH RBP
001015d6  MOV RBP,RSP
001015d9  SUB RSP,0x30
001015dd  MOV qword ptr [RBP + -0x18],RDI
001015e1  MOV qword ptr [RBP + -0x20],RSI
001015e5  MOV qword ptr [RBP + -0x28],RDX
001015e9  MOV qword ptr [RBP + -0x8],0x0
001015f1  JMP 0x00101638
001015f3  MOV RAX,qword ptr [RBP + -0x8]
001015f7  LEA RDX,[RAX + RAX*0x1]
001015fb  MOV RAX,qword ptr [RBP + -0x28]
001015ff  LEA RCX,[RDX + RAX*0x1]
00101603  LEA RAX,[RBP + -0xc]
00101607  MOV RDX,RAX
0010160a  LEA RAX,[0x102070]         ; "%02x " (sscanf fmt reused)
00101611  MOV RSI,RAX
00101614  MOV RDI,RCX
00101617  MOV EAX,0x0
0010161c  CALL 0x001010c0            ; __isoc99_sscanf
00101621  MOV ECX,dword ptr [RBP + -0xc]
00101624  MOV RDX,qword ptr [RBP + -0x18]
00101628  MOV RAX,qword ptr [RBP + -0x8]
0010162c  ADD RAX,RDX
0010162f  MOV EDX,ECX
00101631  MOV byte ptr [RAX],DL
00101633  ADD qword ptr [RBP + -0x8],0x1
00101638  MOV RAX,qword ptr [RBP + -0x8]
0010163c  CMP RAX,qword ptr [RBP + -0x20]
00101640  JNC 0x001016af
00101642  CALL 0x001010e0            ; __ctype_b_loc
00101647  MOV RAX,qword ptr [RAX]
0010164a  MOV RDX,qword ptr [RBP + -0x8]
0010164e  LEA RCX,[RDX + RDX*0x1]
00101652  MOV RDX,qword ptr [RBP + -0x28]
00101656  ADD RDX,RCX
00101659  MOVZX EDX,byte ptr [RDX]
0010165c  MOVSX RDX,DL
00101660  ADD RDX,RDX
00101663  ADD RAX,RDX
00101666  MOVZX EAX,word ptr [RAX]
00101669  MOVZX EAX,AX
0010166c  AND EAX,0x1000             ; _ISxdigit mask
00101671  TEST EAX,EAX
00101673  JZ 0x001016af
00101675  CALL 0x001010e0            ; __ctype_b_loc
0010167a  MOV RAX,qword ptr [RAX]
0010167d  MOV RDX,qword ptr [RBP + -0x8]
00101681  ADD RDX,RDX
00101684  LEA RCX,[RDX + 0x1]
00101688  MOV RDX,qword ptr [RBP + -0x28]
0010168c  ADD RDX,RCX
0010168f  MOVZX EDX,byte ptr [RDX]
00101692  MOVSX RDX,DL
00101696  ADD RDX,RDX
00101699  ADD RAX,RDX
0010169c  MOVZX EAX,word ptr [RAX]
0010169f  MOVZX EAX,AX
001016a2  AND EAX,0x1000
001016a7  TEST EAX,EAX
001016a9  JNZ 0x001015f3
001016af  MOV RAX,qword ptr [RBP + -0x8]
001016b3  LEAVE
001016b4  RET

;=============================================================
; FUN_001016b5  (decodeHexWChars)   addr 001016b5
;=============================================================
001016b5  PUSH RBP
001016b6  MOV RBP,RSP
001016b9  SUB RSP,0x30
001016bd  MOV qword ptr [RBP + -0x18],RDI
001016c1  MOV qword ptr [RBP + -0x20],RSI
001016c5  MOV qword ptr [RBP + -0x28],RDX
001016c9  MOV qword ptr [RBP + -0x8],0x0
001016d1  JMP 0x0010171c
001016d3  MOV RAX,qword ptr [RBP + -0x8]
001016d7  LEA RDX,[RAX*0x8]
001016df  MOV RAX,qword ptr [RBP + -0x28]
001016e3  LEA RCX,[RDX + RAX*0x1]
001016e7  LEA RAX,[RBP + -0xc]
001016eb  MOV RDX,RAX
001016ee  LEA RAX,[0x102078]         ; wide sscanf fmt L"%02x "
001016f5  MOV RSI,RAX
001016f8  MOV RDI,RCX
001016fb  MOV EAX,0x0
00101700  CALL 0x00101080            ; __isoc99_swscanf
00101705  MOV ECX,dword ptr [RBP + -0xc]
00101708  MOV RDX,qword ptr [RBP + -0x18]
0010170c  MOV RAX,qword ptr [RBP + -0x8]
00101710  ADD RAX,RDX
00101713  MOV EDX,ECX
00101715  MOV byte ptr [RAX],DL
00101717  ADD qword ptr [RBP + -0x8],0x1
0010171c  MOV RAX,qword ptr [RBP + -0x8]
00101720  CMP RAX,qword ptr [RBP + -0x20]
00101724  JNC 0x0010176a
00101726  MOV RAX,qword ptr [RBP + -0x8]
0010172a  LEA RDX,[RAX*0x8]
00101732  MOV RAX,qword ptr [RBP + -0x28]
00101736  ADD RAX,RDX
00101739  MOV EAX,dword ptr [RAX]
0010173b  MOV EDI,EAX
0010173d  CALL 0x00101040            ; iswxdigit
00101742  TEST EAX,EAX
00101744  JZ 0x0010176a
00101746  MOV RAX,qword ptr [RBP + -0x8]
0010174a  SHL RAX,0x3
0010174e  LEA RDX,[RAX + 0x4]
00101752  MOV RAX,qword ptr [RBP + -0x28]
00101756  ADD RAX,RDX
00101759  MOV EAX,dword ptr [RAX]
0010175b  MOV EDI,EAX
0010175d  CALL 0x00101040            ; iswxdigit
00101762  TEST EAX,EAX
00101764  JNZ 0x001016d3
0010176a  MOV RAX,qword ptr [RBP + -0x8]
0010176e  LEAVE
0010176f  RET

;=============================================================
; FUN_00101770  (globalReturnsTrue)   addr 00101770
;=============================================================
00101770  PUSH RBP
00101771  MOV RBP,RSP
00101774  MOV EAX,0x1
00101779  POP RBP
0010177a  RET

;=============================================================
; FUN_0010177b  (globalReturnsFalse)   addr 0010177b
;=============================================================
0010177b  PUSH RBP
0010177c  MOV RBP,RSP
0010177f  MOV EAX,0x0
00101784  POP RBP
00101785  RET

;=============================================================
; FUN_00101786  (globalReturnsTrueOrFalse)   addr 00101786
;=============================================================
00101786  PUSH RBP
00101787  MOV RBP,RSP
0010178a  CALL 0x001010d0            ; rand
0010178f  MOV EDX,EAX
00101791  MOV EAX,EDX
00101793  SAR EAX,0x1f
00101796  SHR EAX,0x1f
00101799  ADD EDX,EAX
0010179b  AND EDX,0x1
0010179e  SUB EDX,EAX
001017a0  MOV EAX,EDX                ; rand() % 2
001017a2  POP RBP
001017a3  RET

;=============================================================
; Empty application helper stubs (body: push rbp; mov rbp,rsp; nop; pop rbp; ret)
; addrs 001017a4 001017ab 001017b2 001017b9 001017c0 001017c7 001017ce 001017d5
;       001017dc 001017e3 001017ea 001017f1 001017f8 001017ff 00101806 0010180d
;       00101814 0010181b
; (18 functions, all identical empty bodies; representative listing:)
;=============================================================
001017a4  PUSH RBP
001017a5  MOV RBP,RSP
001017a8  NOP
001017a9  POP RBP
001017aa  RET
; ... 001017ab, 001017b2, 001017b9, 001017c0, 001017c7, 001017ce, 001017d5,
;     001017dc, 001017e3, 001017ea, 001017f1, 001017f8, 001017ff, 00101806,
;     0010180d, 00101814, 0010181b : identical 5-instruction empty bodies.
0010181b  PUSH RBP
0010181c  MOV RBP,RSP
0010181f  NOP
00101820  POP RBP
00101821  RET

; END OF APPLICATION-DEFINED DISASSEMBLY

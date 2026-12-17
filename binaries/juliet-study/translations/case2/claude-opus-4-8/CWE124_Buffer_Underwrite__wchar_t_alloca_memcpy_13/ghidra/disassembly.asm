; BugSpray Q2 Case 2 - raw Ghidra disassembly (evidence record)
; Binary: CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13
; Format: ELF x86:LE:64 (gcc). Base 0x00100000. NO decompiler output used.
; Only application-defined (Juliet source) functions are listed below.
; CRT/toolchain glue (_start/entry, _DT_INIT, _DT_FINI, register/deregister_tm_clones,
; __do_global_dtors_aux/_FINI_0, frame_dummy/_INIT_0, the .plt stub FUN_00101020) and
; PLT import thunks (puts, printf, wmemset, memcpy, srand, time, wprintf, rand,
; __isoc99_sscanf/swscanf, iswxdigit, __ctype_b_loc, __cxa_finalize, __libc_start_main)
; are excluded as library/runtime code.

; ============================================================
; FUN_001011e9  (bad)  - the CWE124 buffer-underwrite function
; ============================================================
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
0010123b  CALL 0x00101060            ; wmemset(dataBadBuffer, L'A'(0x41), 99)
00101240  MOV RAX,qword ptr [RBP + -0x10]
00101244  ADD RAX,0x18c
0010124a  MOV dword ptr [RAX],0x0    ; dataBadBuffer[99] = L'\0'
00101250  MOV EAX,dword ptr [0x00102090]  ; GLOBAL_CONST_FIVE
00101256  CMP EAX,0x5
00101259  JNZ 0x00101267
0010125b  MOV RAX,qword ptr [RBP + -0x10]
0010125f  SUB RAX,0x20               ; data = dataBadBuffer - 8 (wchar_t) = -0x20 bytes
00101263  MOV qword ptr [RBP + -0x8],RAX
00101267  LEA RAX,[RBP + -0x1a0]
0010126e  MOV EDX,0x63
00101273  MOV ESI,0x43
00101278  MOV RDI,RAX
0010127b  CALL 0x00101060            ; wmemset(source, L'C'(0x43), 99)
00101280  MOV dword ptr [RBP + -0x14],0x0 ; source[99] = L'\0'
00101287  LEA RCX,[RBP + -0x1a0]
0010128e  MOV RAX,qword ptr [RBP + -0x8]
00101292  MOV EDX,0x190              ; 400 bytes = 100 * sizeof(wchar_t)
00101297  MOV RSI,RCX
0010129a  MOV RDI,RAX
0010129d  CALL 0x00101090            ; memcpy(data, source, 400)
001012a2  MOV RAX,qword ptr [RBP + -0x8]
001012a6  ADD RAX,0x18c
001012ac  MOV dword ptr [RAX],0x0    ; data[99] = L'\0'
001012b2  MOV RAX,qword ptr [RBP + -0x8]
001012b6  MOV RDI,RAX
001012b9  CALL 0x00101332            ; printWLine(data)
001012be  NOP
001012bf  LEAVE
001012c0  RET

; ============================================================
; FUN_001012c1  (main)
; ============================================================
001012c1  PUSH RBP
001012c2  MOV RBP,RSP
001012c5  SUB RSP,0x10
001012c9  MOV dword ptr [RBP + -0x4],EDI
001012cc  MOV qword ptr [RBP + -0x10],RSI
001012d0  MOV EDI,0x0
001012d5  CALL 0x001010a0            ; time(0)
001012da  MOV EDI,EAX
001012dc  CALL 0x00101070            ; srand(time(0))
001012e1  LEA RAX,[0x102004]         ; "Calling bad()..."
001012e8  MOV RDI,RAX
001012eb  CALL 0x00101310            ; printLine("Calling bad()...")
001012f0  MOV EAX,0x0
001012f5  CALL 0x001011e9            ; bad()
001012fa  LEA RAX,[0x102015]         ; "Finished bad()"
00101301  MOV RDI,RAX
00101304  CALL 0x00101310            ; printLine("Finished bad()")
00101309  MOV EAX,0x0
0010130e  LEAVE
0010130f  RET

; ============================================================
; FUN_00101310  (printLine)  -> if (line) puts(line)
; ============================================================
00101310  PUSH RBP
00101311  MOV RBP,RSP
00101314  SUB RSP,0x10
00101318  MOV qword ptr [RBP + -0x8],RDI
0010131c  CMP qword ptr [RBP + -0x8],0x0
00101321  JZ 0x0010132f
00101323  MOV RAX,qword ptr [RBP + -0x8]
00101327  MOV RDI,RAX
0010132a  CALL 0x00101030            ; puts
0010132f  NOP
00101330  LEAVE
00101331  RET

; ============================================================
; FUN_00101332  (printWLine) -> if (line) wprintf(L"%ls\n", line)
; ============================================================
00101332  PUSH RBP
00101333  MOV RBP,RSP
00101336  SUB RSP,0x10
0010133a  MOV qword ptr [RBP + -0x8],RDI
0010133e  CMP qword ptr [RBP + -0x8],0x0
00101343  JZ 0x00101360
00101345  MOV RAX,qword ptr [RBP + -0x8]
00101349  MOV RSI,RAX
0010134c  LEA RAX,[0x102024]         ; L"%ls\n"
00101353  MOV RDI,RAX
00101356  MOV EAX,0x0
0010135b  CALL 0x001010b0            ; wprintf
00101360  NOP
00101361  LEAVE
00101362  RET

; ============================================================
; FUN_00101363  (printIntLine) -> printf("%d\n", EDI)
; ============================================================
00101363  PUSH RBP
00101364  MOV RBP,RSP
00101367  SUB RSP,0x10
0010136b  MOV dword ptr [RBP + -0x4],EDI
0010136e  MOV EAX,dword ptr [RBP + -0x4]
00101371  MOV ESI,EAX
00101373  LEA RAX,[0x102038]         ; "%d\n"
0010137a  MOV RDI,RAX
0010137d  MOV EAX,0x0
00101382  CALL 0x00101050            ; printf
00101387  NOP
00101388  LEAVE
00101389  RET

; ============================================================
; FUN_0010138a  (printShortLine) -> printf("%hd\n", (short)EDI)
; ============================================================
0010138a  PUSH RBP
0010138b  MOV RBP,RSP
0010138e  SUB RSP,0x10
00101392  MOV EAX,EDI
00101394  MOV word ptr [RBP + -0x4],AX
00101398  MOVSX EAX,word ptr [RBP + -0x4]
0010139c  MOV ESI,EAX
0010139e  LEA RAX,[0x10203c]         ; "%hd\n"
001013a5  MOV RDI,RAX
001013a8  MOV EAX,0x0
001013ad  CALL 0x00101050            ; printf
001013b2  NOP
001013b3  LEAVE
001013b4  RET

; ============================================================
; FUN_001013b5  (printFloatLine) -> printf("%f\n", (double)XMM0)
; ============================================================
001013b5  PUSH RBP
001013b6  MOV RBP,RSP
001013b9  SUB RSP,0x10
001013bd  MOVSS dword ptr [RBP + -0x4],XMM0
001013c2  PXOR XMM1,XMM1
001013c6  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
001013cb  MOVQ RAX,XMM1
001013d0  MOVQ XMM0,RAX
001013d5  LEA RAX,[0x102041]         ; "%f\n"
001013dc  MOV RDI,RAX
001013df  MOV EAX,0x1
001013e4  CALL 0x00101050            ; printf
001013e9  NOP
001013ea  LEAVE
001013eb  RET

; ============================================================
; FUN_001013ec  (printLongLongLine / printLongLine) -> printf("%ld\n", RDI)
; ============================================================
001013ec  PUSH RBP
001013ed  MOV RBP,RSP
001013f0  SUB RSP,0x10
001013f4  MOV qword ptr [RBP + -0x8],RDI
001013f8  MOV RAX,qword ptr [RBP + -0x8]
001013fc  MOV RSI,RAX
001013ff  LEA RAX,[0x102045]         ; "%ld\n"
00101406  MOV RDI,RAX
00101409  MOV EAX,0x0
0010140e  CALL 0x00101050            ; printf
00101413  NOP
00101414  LEAVE
00101415  RET

; ============================================================
; FUN_00101416  (long-value printer #2) -> printf("%ld\n", RDI)
; ============================================================
00101416  PUSH RBP
00101417  MOV RBP,RSP
0010141a  SUB RSP,0x10
0010141e  MOV qword ptr [RBP + -0x8],RDI
00101422  MOV RAX,qword ptr [RBP + -0x8]
00101426  MOV RSI,RAX
00101429  LEA RAX,[0x102045]         ; "%ld\n"
00101430  MOV RDI,RAX
00101433  MOV EAX,0x0
00101438  CALL 0x00101050            ; printf
0010143d  NOP
0010143e  LEAVE
0010143f  RET

; ============================================================
; FUN_00101440  (printSize_tLine) -> printf("%zu\n", RDI)
; ============================================================
00101440  PUSH RBP
00101441  MOV RBP,RSP
00101444  SUB RSP,0x10
00101448  MOV qword ptr [RBP + -0x8],RDI
0010144c  MOV RAX,qword ptr [RBP + -0x8]
00101450  MOV RSI,RAX
00101453  LEA RAX,[0x10204a]         ; "%zu\n"
0010145a  MOV RDI,RAX
0010145d  MOV EAX,0x0
00101462  CALL 0x00101050            ; printf
00101467  NOP
00101468  LEAVE
00101469  RET

; ============================================================
; FUN_0010146a  (printHexCharLine) -> printf("%02x\n", (signed char)EDI)
; ============================================================
0010146a  PUSH RBP
0010146b  MOV RBP,RSP
0010146e  SUB RSP,0x10
00101472  MOV EAX,EDI
00101474  MOV byte ptr [RBP + -0x4],AL
00101477  MOVSX EAX,byte ptr [RBP + -0x4]
0010147b  MOV ESI,EAX
0010147d  LEA RAX,[0x10204f]         ; "%02x\n"
00101484  MOV RDI,RAX
00101487  MOV EAX,0x0
0010148c  CALL 0x00101050            ; printf
00101491  NOP
00101492  LEAVE
00101493  RET

; ============================================================
; FUN_00101494  (printWcharLine) -> wc={EDI,0}; printf("%ls\n", &wc)
; ============================================================
00101494  PUSH RBP
00101495  MOV RBP,RSP
00101498  SUB RSP,0x20
0010149c  MOV dword ptr [RBP + -0x14],EDI
0010149f  MOV EAX,dword ptr [RBP + -0x14]
001014a2  MOV dword ptr [RBP + -0x8],EAX
001014a5  MOV dword ptr [RBP + -0x4],0x0
001014ac  LEA RAX,[RBP + -0x8]
001014b0  MOV RSI,RAX
001014b3  LEA RAX,[0x102055]         ; "%ls\n"
001014ba  MOV RDI,RAX
001014bd  MOV EAX,0x0
001014c2  CALL 0x00101050            ; printf
001014c7  NOP
001014c8  LEAVE
001014c9  RET

; ============================================================
; FUN_001014ca  (printUnsignedLine) -> printf("%u\n", EDI)
; ============================================================
001014ca  PUSH RBP
001014cb  MOV RBP,RSP
001014ce  SUB RSP,0x10
001014d2  MOV dword ptr [RBP + -0x4],EDI
001014d5  MOV EAX,dword ptr [RBP + -0x4]
001014d8  MOV ESI,EAX
001014da  LEA RAX,[0x10205a]         ; "%u\n"
001014e1  MOV RDI,RAX
001014e4  MOV EAX,0x0
001014e9  CALL 0x00101050            ; printf
001014ee  NOP
001014ef  LEAVE
001014f0  RET

; ============================================================
; FUN_001014f1  (printHexByteLine) -> printf("%02x\n", (unsigned char)EDI)
; ============================================================
001014f1  PUSH RBP
001014f2  MOV RBP,RSP
001014f5  SUB RSP,0x10
001014f9  MOV EAX,EDI
001014fb  MOV byte ptr [RBP + -0x4],AL
001014fe  MOVZX EAX,byte ptr [RBP + -0x4]
00101502  MOV ESI,EAX
00101504  LEA RAX,[0x10204f]         ; "%02x\n"
0010150b  MOV RDI,RAX
0010150e  MOV EAX,0x0
00101513  CALL 0x00101050            ; printf
00101518  NOP
00101519  LEAVE
0010151a  RET

; ============================================================
; FUN_0010151b  (printDoubleLine) -> printf("%g\n", XMM0)
; ============================================================
0010151b  PUSH RBP
0010151c  MOV RBP,RSP
0010151f  SUB RSP,0x10
00101523  MOVSD qword ptr [RBP + -0x8],XMM0
00101528  MOV RAX,qword ptr [RBP + -0x8]
0010152c  MOVQ XMM0,RAX
00101531  LEA RAX,[0x10205e]         ; "%g\n"
00101538  MOV RDI,RAX
0010153b  MOV EAX,0x1
00101540  CALL 0x00101050            ; printf
00101545  NOP
00101546  LEAVE
00101547  RET

; ============================================================
; FUN_00101548  (printStructLine) -> printf("%d -- %d\n", s->[0], s->[4])
; ============================================================
00101548  PUSH RBP
00101549  MOV RBP,RSP
0010154c  SUB RSP,0x10
00101550  MOV qword ptr [RBP + -0x8],RDI
00101554  MOV RAX,qword ptr [RBP + -0x8]
00101558  MOV EDX,dword ptr [RAX + 0x4]
0010155b  MOV RAX,qword ptr [RBP + -0x8]
0010155f  MOV EAX,dword ptr [RAX]
00101561  MOV ESI,EAX
00101563  LEA RAX,[0x102062]         ; "%d -- %d\n"
0010156a  MOV RDI,RAX
0010156d  MOV EAX,0x0
00101572  CALL 0x00101050            ; printf
00101577  NOP
00101578  LEAVE
00101579  RET

; ============================================================
; FUN_0010157a  (printBytesLine) -> for i in 0..len printf("%02x", p[i]); puts("")
; ============================================================
0010157a  PUSH RBP
0010157b  MOV RBP,RSP
0010157e  SUB RSP,0x20
00101582  MOV qword ptr [RBP + -0x18],RDI
00101586  MOV qword ptr [RBP + -0x20],RSI
0010158a  MOV qword ptr [RBP + -0x8],0x0
00101592  JMP 0x001015c0
00101594  MOV RDX,qword ptr [RBP + -0x18]
00101598  MOV RAX,qword ptr [RBP + -0x8]
0010159c  ADD RAX,RDX
0010159f  MOVZX EAX,byte ptr [RAX]
001015a2  MOVZX EAX,AL
001015a5  MOV ESI,EAX
001015a7  LEA RAX,[0x10206c]         ; "%02x"
001015ae  MOV RDI,RAX
001015b1  MOV EAX,0x0
001015b6  CALL 0x00101050            ; printf
001015bb  ADD qword ptr [RBP + -0x8],0x1
001015c0  MOV RAX,qword ptr [RBP + -0x8]
001015c4  CMP RAX,qword ptr [RBP + -0x20]
001015c8  JC 0x00101594
001015ca  LEA RAX,[0x102071]         ; "" (empty string)
001015d1  MOV RDI,RAX
001015d4  CALL 0x00101030            ; puts("")
001015d9  NOP
001015da  LEAVE
001015db  RET

; ============================================================
; FUN_001015dc  (decodeHexChars) -> sscanf("%02x") loop, isxdigit guard; returns count
; ============================================================
001015dc  PUSH RBP
001015dd  MOV RBP,RSP
001015e0  SUB RSP,0x30
001015e4  MOV qword ptr [RBP + -0x18],RDI
001015e8  MOV qword ptr [RBP + -0x20],RSI
001015ec  MOV qword ptr [RBP + -0x28],RDX
001015f0  MOV qword ptr [RBP + -0x8],0x0
001015f8  JMP 0x0010163f
001015fa  MOV RAX,qword ptr [RBP + -0x8]
001015fe  LEA RDX,[RAX + RAX*0x1]
00101602  MOV RAX,qword ptr [RBP + -0x28]
00101606  LEA RCX,[RDX + RAX*0x1]
0010160a  LEA RAX,[RBP + -0xc]
0010160e  MOV RDX,RAX
00101611  LEA RAX,[0x10206c]         ; "%02x"
00101618  MOV RSI,RAX
0010161b  MOV RDI,RCX
0010161e  MOV EAX,0x0
00101623  CALL 0x001010c0            ; __isoc99_sscanf
00101628  MOV ECX,dword ptr [RBP + -0xc]
0010162b  MOV RDX,qword ptr [RBP + -0x18]
0010162f  MOV RAX,qword ptr [RBP + -0x8]
00101633  ADD RAX,RDX
00101636  MOV EDX,ECX
00101638  MOV byte ptr [RAX],DL
0010163a  ADD qword ptr [RBP + -0x8],0x1
0010163f  MOV RAX,qword ptr [RBP + -0x8]
00101643  CMP RAX,qword ptr [RBP + -0x20]
00101647  JNC 0x001016b6
00101649  CALL 0x001010e0            ; __ctype_b_loc
0010164e  MOV RAX,qword ptr [RAX]
00101651  MOV RDX,qword ptr [RBP + -0x8]
00101655  LEA RCX,[RDX + RDX*0x1]
00101659  MOV RDX,qword ptr [RBP + -0x28]
0010165d  ADD RDX,RCX
00101660  MOVZX EDX,byte ptr [RDX]
00101663  MOVSX RDX,DL
00101667  ADD RDX,RDX
0010166a  ADD RAX,RDX
0010166d  MOVZX EAX,word ptr [RAX]
00101670  MOVZX EAX,AX
00101673  AND EAX,0x1000             ; _ISxdigit
00101678  TEST EAX,EAX
0010167a  JZ 0x001016b6
0010167c  CALL 0x001010e0            ; __ctype_b_loc
00101681  MOV RAX,qword ptr [RAX]
00101684  MOV RDX,qword ptr [RBP + -0x8]
00101688  ADD RDX,RDX
0010168b  LEA RCX,[RDX + 0x1]
0010168f  MOV RDX,qword ptr [RBP + -0x28]
00101693  ADD RDX,RCX
00101696  MOVZX EDX,byte ptr [RDX]
00101699  MOVSX RDX,DL
0010169d  ADD RDX,RDX
001016a0  ADD RAX,RDX
001016a3  MOVZX EAX,word ptr [RAX]
001016a6  MOVZX EAX,AX
001016a9  AND EAX,0x1000
001016ae  TEST EAX,EAX
001016b0  JNZ 0x001015fa
001016b6  MOV RAX,qword ptr [RBP + -0x8]
001016ba  LEAVE
001016bb  RET

; ============================================================
; FUN_001016bc  (decodeHexWChars) -> swscanf("%02x") loop, iswxdigit guard; returns count
; ============================================================
001016bc  PUSH RBP
001016bd  MOV RBP,RSP
001016c0  SUB RSP,0x30
001016c4  MOV qword ptr [RBP + -0x18],RDI
001016c8  MOV qword ptr [RBP + -0x20],RSI
001016cc  MOV qword ptr [RBP + -0x28],RDX
001016d0  MOV qword ptr [RBP + -0x8],0x0
001016d8  JMP 0x00101723
001016da  MOV RAX,qword ptr [RBP + -0x8]
001016de  LEA RDX,[RAX*0x8]
001016e6  MOV RAX,qword ptr [RBP + -0x28]
001016ea  LEA RCX,[RDX + RAX*0x1]
001016ee  LEA RAX,[RBP + -0xc]
001016f2  MOV RDX,RAX
001016f5  LEA RAX,[0x102074]         ; L"%02x" (wide)
001016fc  MOV RSI,RAX
001016ff  MOV RDI,RCX
00101702  MOV EAX,0x0
00101707  CALL 0x00101080            ; __isoc99_swscanf
0010170c  MOV ECX,dword ptr [RBP + -0xc]
0010170f  MOV RDX,qword ptr [RBP + -0x18]
00101713  MOV RAX,qword ptr [RBP + -0x8]
00101717  ADD RAX,RDX
0010171a  MOV EDX,ECX
0010171c  MOV byte ptr [RAX],DL
0010171e  ADD qword ptr [RBP + -0x8],0x1
00101723  MOV RAX,qword ptr [RBP + -0x8]
00101727  CMP RAX,qword ptr [RBP + -0x20]
0010172b  JNC 0x00101771
0010172d  MOV RAX,qword ptr [RBP + -0x8]
00101731  LEA RDX,[RAX*0x8]
00101739  MOV RAX,qword ptr [RBP + -0x28]
0010173d  ADD RAX,RDX
00101740  MOV EAX,dword ptr [RAX]
00101742  MOV EDI,EAX
00101744  CALL 0x00101040            ; iswxdigit
00101749  TEST EAX,EAX
0010174b  JZ 0x00101771
0010174d  MOV RAX,qword ptr [RBP + -0x8]
00101751  SHL RAX,0x3
00101755  LEA RDX,[RAX + 0x4]
00101759  MOV RAX,qword ptr [RBP + -0x28]
0010175d  ADD RAX,RDX
00101760  MOV EAX,dword ptr [RAX]
00101762  MOV EDI,EAX
00101764  CALL 0x00101040            ; iswxdigit
00101769  TEST EAX,EAX
0010176b  JNZ 0x001016da
00101771  MOV RAX,qword ptr [RBP + -0x8]
00101775  LEAVE
00101776  RET

; ============================================================
; FUN_00101777  (globalReturnsTrue) -> return 1
; ============================================================
00101777  PUSH RBP
00101778  MOV RBP,RSP
0010177b  MOV EAX,0x1
00101780  POP RBP
00101781  RET

; ============================================================
; FUN_00101782  (globalReturnsFalse) -> return 0
; ============================================================
00101782  PUSH RBP
00101783  MOV RBP,RSP
00101786  MOV EAX,0x0
0010178b  POP RBP
0010178c  RET

; ============================================================
; FUN_0010178d  (globalReturnsTrueOrFalse) -> return rand() % 2
; ============================================================
0010178d  PUSH RBP
0010178e  MOV RBP,RSP
00101791  CALL 0x001010d0            ; rand
00101796  MOV EDX,EAX
00101798  MOV EAX,EDX
0010179a  SAR EAX,0x1f
0010179d  SHR EAX,0x1f
001017a0  ADD EDX,EAX
001017a2  AND EDX,0x1
001017a5  SUB EDX,EAX
001017a7  MOV EAX,EDX
001017a9  POP RBP
001017aa  RET

; ============================================================
; FUN_001017ab .. FUN_00101822  (18 empty no-op functions, 7 bytes each)
; All identical: PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
; ============================================================
001017ab  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017b2  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017b9  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017c0  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017c7  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ce  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017d5  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017dc  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017e3  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ea  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017f1  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017f8  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ff  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101806  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
0010180d  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101814  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
0010181b  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101822  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET

; End of application-defined disassembly. No decompiler (decompile_function / force_decompile)
; was invoked at any point; all listings above come from disassemble_function.

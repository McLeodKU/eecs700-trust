; Raw disassembly (Ghidra MCP disassemble output, verbatim) for all application-defined functions.
; Binary: CWE124_Buffer_Underwrite__CWE839_negative_08  (ELF x86-64 PIE, stripped)
; Evidence record for Q2 Case 2 (direct binary->Rust). NO decompiler output was used.
; Format: <address>  <mnemonic>  <operands>

; ===== FUN_001011c9  (staticReturnsTrue)  size=11 =====
001011c9  PUSH   RBP
001011ca  MOV    RBP, RSP
001011cd  MOV    EAX, 0x1
001011d2  POP    RBP
001011d3  RET

; ===== FUN_001011d4  (staticReturnsFalse)  size=11 =====
001011d4  PUSH   RBP
001011d5  MOV    RBP, RSP
001011d8  MOV    EAX, 0x0
001011dd  POP    RBP
001011de  RET

; ===== FUN_001011df  (bad)  size=141 =====
001011df  PUSH   RBP
001011e0  MOV    RBP, RSP
001011e3  SUB    RSP, 0x30
001011e7  MOV    dword ptr [RBP + -0x4], 0xffffffff
001011ee  MOV    EAX, 0x0
001011f3  CALL   0x001011c9
001011f8  TEST   EAX, EAX
001011fa  JZ     0x00101203
001011fc  MOV    dword ptr [RBP + -0x4], 0xfffffffb
00101203  MOV    EAX, 0x0
00101208  CALL   0x001011c9
0010120d  TEST   EAX, EAX
0010120f  JZ     0x00101269
00101211  PXOR   XMM0, XMM0
00101215  MOVAPS xmmword ptr [RBP + -0x30], XMM0
00101219  MOVAPS xmmword ptr [RBP + -0x20], XMM0
0010121d  MOVQ   qword ptr [RBP + -0x10], XMM0
00101222  CMP    dword ptr [RBP + -0x4], 0x9
00101226  JG     0x0010125a
00101228  MOV    EAX, dword ptr [RBP + -0x4]
0010122b  CDQE
0010122d  MOV    dword ptr [RBP + RAX*0x4 + -0x30], 0x1
00101235  MOV    dword ptr [RBP + -0x8], 0x0
0010123c  JMP    0x00101252
0010123e  MOV    EAX, dword ptr [RBP + -0x8]
00101241  CDQE
00101243  MOV    EAX, dword ptr [RBP + RAX*0x4 + -0x30]
00101247  MOV    EDI, EAX
00101249  CALL   0x0010130e
0010124e  ADD    dword ptr [RBP + -0x8], 0x1
00101252  CMP    dword ptr [RBP + -0x8], 0x9
00101256  JLE    0x0010123e
00101258  JMP    0x00101269
0010125a  LEA    RAX, [0x102008]
00101261  MOV    RDI, RAX
00101264  CALL   0x001012bb
00101269  NOP
0010126a  LEAVE
0010126b  RET

; ===== FUN_0010126c  (main)  size=79 =====
0010126c  PUSH   RBP
0010126d  MOV    RBP, RSP
00101270  SUB    RSP, 0x10
00101274  MOV    dword ptr [RBP + -0x4], EDI
00101277  MOV    qword ptr [RBP + -0x10], RSI
0010127b  MOV    EDI, 0x0
00101280  CALL   0x00101080          ; time
00101285  MOV    EDI, EAX
00101287  CALL   0x00101060          ; srand
0010128c  LEA    RAX, [0x102028]     ; "Calling bad()..."
00101293  MOV    RDI, RAX
00101296  CALL   0x001012bb          ; printLine
0010129b  MOV    EAX, 0x0
001012a0  CALL   0x001011df          ; bad
001012a5  LEA    RAX, [0x102039]     ; "Finished bad()"
001012ac  MOV    RDI, RAX
001012af  CALL   0x001012bb          ; printLine
001012b4  MOV    EAX, 0x0
001012b9  LEAVE
001012ba  RET

; ===== FUN_001012bb  (printLine)  size=34 =====
001012bb  PUSH   RBP
001012bc  MOV    RBP, RSP
001012bf  SUB    RSP, 0x10
001012c3  MOV    qword ptr [RBP + -0x8], RDI
001012c7  CMP    qword ptr [RBP + -0x8], 0x0
001012cc  JZ     0x001012da
001012ce  MOV    RAX, qword ptr [RBP + -0x8]
001012d2  MOV    RDI, RAX
001012d5  CALL   0x00101030          ; puts
001012da  NOP
001012db  LEAVE
001012dc  RET

; ===== FUN_001012dd  (printWLine)  size=49 =====
001012dd  PUSH   RBP
001012de  MOV    RBP, RSP
001012e1  SUB    RSP, 0x10
001012e5  MOV    qword ptr [RBP + -0x8], RDI
001012e9  CMP    qword ptr [RBP + -0x8], 0x0
001012ee  JZ     0x0010130b
001012f0  MOV    RAX, qword ptr [RBP + -0x8]
001012f4  MOV    RSI, RAX
001012f7  LEA    RAX, [0x102048]     ; L"%ls\n"
001012fe  MOV    RDI, RAX
00101301  MOV    EAX, 0x0
00101306  CALL   0x00101090          ; wprintf
0010130b  NOP
0010130c  LEAVE
0010130d  RET

; ===== FUN_0010130e  (printIntLine)  size=39 =====
0010130e  PUSH   RBP
0010130f  MOV    RBP, RSP
00101312  SUB    RSP, 0x10
00101316  MOV    dword ptr [RBP + -0x4], EDI
00101319  MOV    EAX, dword ptr [RBP + -0x4]
0010131c  MOV    ESI, EAX
0010131e  LEA    RAX, [0x10205c]     ; "%d\n"
00101325  MOV    RDI, RAX
00101328  MOV    EAX, 0x0
0010132d  CALL   0x00101050          ; printf
00101332  NOP
00101333  LEAVE
00101334  RET

; ===== FUN_00101335  (printShortLine)  size=43 =====
00101335  PUSH   RBP
00101336  MOV    RBP, RSP
00101339  SUB    RSP, 0x10
0010133d  MOV    EAX, EDI
0010133f  MOV    word ptr [RBP + -0x4], AX
00101343  MOVSX  EAX, word ptr [RBP + -0x4]
00101347  MOV    ESI, EAX
00101349  LEA    RAX, [0x102060]     ; "%hd\n"
00101350  MOV    RDI, RAX
00101353  MOV    EAX, 0x0
00101358  CALL   0x00101050          ; printf
0010135d  NOP
0010135e  LEAVE
0010135f  RET

; ===== FUN_00101360  (printFloatLine)  size=55 =====
00101360  PUSH   RBP
00101361  MOV    RBP, RSP
00101364  SUB    RSP, 0x10
00101368  MOVSS  dword ptr [RBP + -0x4], XMM0
0010136d  PXOR   XMM1, XMM1
00101371  CVTSS2SD XMM1, dword ptr [RBP + -0x4]
00101376  MOVQ   RAX, XMM1
0010137b  MOVQ   XMM0, RAX
00101380  LEA    RAX, [0x102065]     ; "%f\n"
00101387  MOV    RDI, RAX
0010138a  MOV    EAX, 0x1
0010138f  CALL   0x00101050          ; printf
00101394  NOP
00101395  LEAVE
00101396  RET

; ===== FUN_00101397  (printLongLine)  size=42 =====
00101397  PUSH   RBP
00101398  MOV    RBP, RSP
0010139b  SUB    RSP, 0x10
0010139f  MOV    qword ptr [RBP + -0x8], RDI
001013a3  MOV    RAX, qword ptr [RBP + -0x8]
001013a7  MOV    RSI, RAX
001013aa  LEA    RAX, [0x102069]     ; "%ld\n"
001013b1  MOV    RDI, RAX
001013b4  MOV    EAX, 0x0
001013b9  CALL   0x00101050          ; printf
001013be  NOP
001013bf  LEAVE
001013c0  RET

; ===== FUN_001013c1  (printLongLongLine)  size=42 =====
001013c1  PUSH   RBP
001013c2  MOV    RBP, RSP
001013c5  SUB    RSP, 0x10
001013c9  MOV    qword ptr [RBP + -0x8], RDI
001013cd  MOV    RAX, qword ptr [RBP + -0x8]
001013d1  MOV    RSI, RAX
001013d4  LEA    RAX, [0x102069]     ; "%ld\n"
001013db  MOV    RDI, RAX
001013de  MOV    EAX, 0x0
001013e3  CALL   0x00101050          ; printf
001013e8  NOP
001013e9  LEAVE
001013ea  RET

; ===== FUN_001013eb  (printSizeTLine)  size=42 =====
001013eb  PUSH   RBP
001013ec  MOV    RBP, RSP
001013ef  SUB    RSP, 0x10
001013f3  MOV    qword ptr [RBP + -0x8], RDI
001013f7  MOV    RAX, qword ptr [RBP + -0x8]
001013fb  MOV    RSI, RAX
001013fe  LEA    RAX, [0x10206e]     ; "%zu\n"
00101405  MOV    RDI, RAX
00101408  MOV    EAX, 0x0
0010140d  CALL   0x00101050          ; printf
00101412  NOP
00101413  LEAVE
00101414  RET

; ===== FUN_00101415  (printHexCharLine, signed char)  size=42 =====
00101415  PUSH   RBP
00101416  MOV    RBP, RSP
00101419  SUB    RSP, 0x10
0010141d  MOV    EAX, EDI
0010141f  MOV    byte ptr [RBP + -0x4], AL
00101422  MOVSX  EAX, byte ptr [RBP + -0x4]
00101426  MOV    ESI, EAX
00101428  LEA    RAX, [0x102073]     ; "%02x\n"
0010142f  MOV    RDI, RAX
00101432  MOV    EAX, 0x0
00101437  CALL   0x00101050          ; printf
0010143c  NOP
0010143d  LEAVE
0010143e  RET

; ===== FUN_0010143f  (printWcharLine, "%ls" over {int,0})  size=54 =====
0010143f  PUSH   RBP
00101440  MOV    RBP, RSP
00101443  SUB    RSP, 0x20
00101447  MOV    dword ptr [RBP + -0x14], EDI
0010144a  MOV    EAX, dword ptr [RBP + -0x14]
0010144d  MOV    dword ptr [RBP + -0x8], EAX
00101450  MOV    dword ptr [RBP + -0x4], 0x0
00101457  LEA    RAX, [RBP + -0x8]
0010145b  MOV    RSI, RAX
0010145e  LEA    RAX, [0x102079]     ; "%ls\n"
00101465  MOV    RDI, RAX
00101468  MOV    EAX, 0x0
0010146d  CALL   0x00101050          ; printf
00101472  NOP
00101473  LEAVE
00101474  RET

; ===== FUN_00101475  (printUnsignedLine)  size=39 =====
00101475  PUSH   RBP
00101476  MOV    RBP, RSP
00101479  SUB    RSP, 0x10
0010147d  MOV    dword ptr [RBP + -0x4], EDI
00101480  MOV    EAX, dword ptr [RBP + -0x4]
00101483  MOV    ESI, EAX
00101485  LEA    RAX, [0x10207e]     ; "%u\n"
0010148c  MOV    RDI, RAX
0010148f  MOV    EAX, 0x0
00101494  CALL   0x00101050          ; printf
00101499  NOP
0010149a  LEAVE
0010149b  RET

; ===== FUN_0010149c  (printHexUnsignedCharLine, unsigned char)  size=42 =====
0010149c  PUSH   RBP
0010149d  MOV    RBP, RSP
001014a0  SUB    RSP, 0x10
001014a4  MOV    EAX, EDI
001014a6  MOV    byte ptr [RBP + -0x4], AL
001014a9  MOVZX  EAX, byte ptr [RBP + -0x4]
001014ad  MOV    ESI, EAX
001014af  LEA    RAX, [0x102073]     ; "%02x\n"
001014b6  MOV    RDI, RAX
001014b9  MOV    EAX, 0x0
001014be  CALL   0x00101050          ; printf
001014c3  NOP
001014c4  LEAVE
001014c5  RET

; ===== FUN_001014c6  (printDoubleLine)  size=45 =====
001014c6  PUSH   RBP
001014c7  MOV    RBP, RSP
001014ca  SUB    RSP, 0x10
001014ce  MOVSD  qword ptr [RBP + -0x8], XMM0
001014d3  MOV    RAX, qword ptr [RBP + -0x8]
001014d7  MOVQ   XMM0, RAX
001014dc  LEA    RAX, [0x102082]     ; "%g\n"
001014e3  MOV    RDI, RAX
001014e6  MOV    EAX, 0x1
001014eb  CALL   0x00101050          ; printf
001014f0  NOP
001014f1  LEAVE
001014f2  RET

; ===== FUN_001014f3  (printStructLine, "%d -- %d")  size=50 =====
001014f3  PUSH   RBP
001014f4  MOV    RBP, RSP
001014f7  SUB    RSP, 0x10
001014fb  MOV    qword ptr [RBP + -0x8], RDI
001014ff  MOV    RAX, qword ptr [RBP + -0x8]
00101503  MOV    EDX, dword ptr [RAX + 0x4]
00101506  MOV    RAX, qword ptr [RBP + -0x8]
0010150a  MOV    EAX, dword ptr [RAX]
0010150c  MOV    ESI, EAX
0010150e  LEA    RAX, [0x102086]     ; "%d -- %d\n"
00101515  MOV    RDI, RAX
00101518  MOV    EAX, 0x0
0010151d  CALL   0x00101050          ; printf
00101522  NOP
00101523  LEAVE
00101524  RET

; ===== FUN_00101525  (printBytesLine)  size=98 =====
00101525  PUSH   RBP
00101526  MOV    RBP, RSP
00101529  SUB    RSP, 0x20
0010152d  MOV    qword ptr [RBP + -0x18], RDI
00101531  MOV    qword ptr [RBP + -0x20], RSI
00101535  MOV    qword ptr [RBP + -0x8], 0x0
0010153d  JMP    0x0010156b
0010153f  MOV    RDX, qword ptr [RBP + -0x18]
00101543  MOV    RAX, qword ptr [RBP + -0x8]
00101547  ADD    RAX, RDX
0010154a  MOVZX  EAX, byte ptr [RAX]
0010154d  MOVZX  EAX, AL
00101550  MOV    ESI, EAX
00101552  LEA    RAX, [0x102090]     ; "%02x"
00101559  MOV    RDI, RAX
0010155c  MOV    EAX, 0x0
00101561  CALL   0x00101050          ; printf
00101566  ADD    qword ptr [RBP + -0x8], 0x1
0010156b  MOV    RAX, qword ptr [RBP + -0x8]
0010156f  CMP    RAX, qword ptr [RBP + -0x20]
00101573  JC     0x0010153f
00101575  LEA    RAX, [0x102095]     ; "" (empty string -> newline)
0010157c  MOV    RDI, RAX
0010157f  CALL   0x00101030          ; puts
00101584  NOP
00101585  LEAVE
00101586  RET

; ===== FUN_00101587  (decodeHexChars)  size=224 =====
00101587  PUSH   RBP
00101588  MOV    RBP, RSP
0010158b  SUB    RSP, 0x30
0010158f  MOV    qword ptr [RBP + -0x18], RDI      ; dst
00101593  MOV    qword ptr [RBP + -0x20], RSI      ; dstLen
00101597  MOV    qword ptr [RBP + -0x28], RDX      ; src
0010159b  MOV    qword ptr [RBP + -0x8], 0x0       ; i=0
001015a3  JMP    0x001015ea
001015a5  MOV    RAX, qword ptr [RBP + -0x8]
001015a9  LEA    RDX, [RAX + RAX*0x1]              ; 2*i
001015ad  MOV    RAX, qword ptr [RBP + -0x28]
001015b1  LEA    RCX, [RDX + RAX*0x1]              ; &src[2*i]
001015b5  LEA    RAX, [RBP + -0xc]
001015b9  MOV    RDX, RAX
001015bc  LEA    RAX, [0x102090]                   ; "%02x"
001015c3  MOV    RSI, RAX
001015c6  MOV    RDI, RCX
001015c9  MOV    EAX, 0x0
001015ce  CALL   0x001010a0                        ; __isoc99_sscanf
001015d3  MOV    ECX, dword ptr [RBP + -0xc]
001015d6  MOV    RDX, qword ptr [RBP + -0x18]
001015da  MOV    RAX, qword ptr [RBP + -0x8]
001015de  ADD    RAX, RDX
001015e1  MOV    EDX, ECX
001015e3  MOV    byte ptr [RAX], DL                ; dst[i]=val
001015e5  ADD    qword ptr [RBP + -0x8], 0x1       ; i++
001015ea  MOV    RAX, qword ptr [RBP + -0x8]
001015ee  CMP    RAX, qword ptr [RBP + -0x20]
001015f2  JNC    0x00101661                        ; if i>=dstLen end
001015f4  CALL   0x001010c0                        ; __ctype_b_loc
001015f9  MOV    RAX, qword ptr [RAX]
001015fc  MOV    RDX, qword ptr [RBP + -0x8]
00101600  LEA    RCX, [RDX + RDX*0x1]              ; 2*i
00101604  MOV    RDX, qword ptr [RBP + -0x28]
00101608  ADD    RDX, RCX
0010160b  MOVZX  EDX, byte ptr [RDX]               ; src[2*i]
0010160e  MOVSX  RDX, DL
00101612  ADD    RDX, RDX
00101615  ADD    RAX, RDX
00101618  MOVZX  EAX, word ptr [RAX]
0010161b  MOVZX  EAX, AX
0010161e  AND    EAX, 0x1000                       ; isxdigit bit
00101623  TEST   EAX, EAX
00101625  JZ     0x00101661
00101627  CALL   0x001010c0                        ; __ctype_b_loc
0010162c  MOV    RAX, qword ptr [RAX]
0010162f  MOV    RDX, qword ptr [RBP + -0x8]
00101633  ADD    RDX, RDX
00101636  LEA    RCX, [RDX + 0x1]                  ; 2*i+1
0010163a  MOV    RDX, qword ptr [RBP + -0x28]
0010163e  ADD    RDX, RCX
00101641  MOVZX  EDX, byte ptr [RDX]               ; src[2*i+1]
00101644  MOVSX  RDX, DL
00101648  ADD    RDX, RDX
0010164b  ADD    RAX, RDX
0010164e  MOVZX  EAX, word ptr [RAX]
00101651  MOVZX  EAX, AX
00101654  AND    EAX, 0x1000
00101659  TEST   EAX, EAX
0010165b  JNZ    0x001015a5
00101661  MOV    RAX, qword ptr [RBP + -0x8]
00101665  LEAVE
00101666  RET

; ===== FUN_00101667  (decodeHexWChars)  size=187 =====
00101667  PUSH   RBP
00101668  MOV    RBP, RSP
0010166b  SUB    RSP, 0x30
0010166f  MOV    qword ptr [RBP + -0x18], RDI      ; dst
00101673  MOV    qword ptr [RBP + -0x20], RSI      ; dstLen
00101677  MOV    qword ptr [RBP + -0x28], RDX      ; src (wchar*)
0010167b  MOV    qword ptr [RBP + -0x8], 0x0
00101683  JMP    0x001016ce
00101685  MOV    RAX, qword ptr [RBP + -0x8]
00101689  LEA    RDX, [RAX*0x8]                    ; 8*i (2 wchars)
00101691  MOV    RAX, qword ptr [RBP + -0x28]
00101695  LEA    RCX, [RDX + RAX*0x1]              ; &src[2*i]
00101699  LEA    RAX, [RBP + -0xc]
0010169d  MOV    RDX, RAX
001016a0  LEA    RAX, [0x102098]                   ; L"%02x"
001016a7  MOV    RSI, RAX
001016aa  MOV    RDI, RCX
001016ad  MOV    EAX, 0x0
001016b2  CALL   0x00101070                        ; __isoc99_swscanf
001016b7  MOV    ECX, dword ptr [RBP + -0xc]
001016ba  MOV    RDX, qword ptr [RBP + -0x18]
001016be  MOV    RAX, qword ptr [RBP + -0x8]
001016c2  ADD    RAX, RDX
001016c5  MOV    EDX, ECX
001016c7  MOV    byte ptr [RAX], DL                ; dst[i]=(char)val
001016c9  ADD    qword ptr [RBP + -0x8], 0x1
001016ce  MOV    RAX, qword ptr [RBP + -0x8]
001016d2  CMP    RAX, qword ptr [RBP + -0x20]
001016d6  JNC    0x0010171c
001016d8  MOV    RAX, qword ptr [RBP + -0x8]
001016dc  LEA    RDX, [RAX*0x8]
001016e4  MOV    RAX, qword ptr [RBP + -0x28]
001016e8  ADD    RAX, RDX
001016eb  MOV    EAX, dword ptr [RAX]              ; src[2*i]
001016ed  MOV    EDI, EAX
001016ef  CALL   0x00101040                        ; iswxdigit
001016f4  TEST   EAX, EAX
001016f6  JZ     0x0010171c
001016f8  MOV    RAX, qword ptr [RBP + -0x8]
001016fc  SHL    RAX, 0x3
00101700  LEA    RDX, [RAX + 0x4]                  ; src[2*i+1]
00101704  MOV    RAX, qword ptr [RBP + -0x28]
00101708  ADD    RAX, RDX
0010170b  MOV    EAX, dword ptr [RAX]
0010170d  MOV    EDI, EAX
0010170f  CALL   0x00101040                        ; iswxdigit
00101714  TEST   EAX, EAX
00101716  JNZ    0x00101685
0010171c  MOV    RAX, qword ptr [RBP + -0x8]
00101720  LEAVE
00101721  RET

; ===== FUN_00101722  (globalReturnsTrue)  size=11 =====
00101722  PUSH   RBP
00101723  MOV    RBP, RSP
00101726  MOV    EAX, 0x1
0010172b  POP    RBP
0010172c  RET

; ===== FUN_0010172d  (globalReturnsFalse)  size=11 =====
0010172d  PUSH   RBP
0010172e  MOV    RBP, RSP
00101731  MOV    EAX, 0x0
00101736  POP    RBP
00101737  RET

; ===== FUN_00101738  (globalReturnsTrueOrFalse = rand()%2)  size=30 =====
00101738  PUSH   RBP
00101739  MOV    RBP, RSP
0010173c  CALL   0x001010b0          ; rand
00101741  MOV    EDX, EAX
00101743  MOV    EAX, EDX
00101745  SAR    EAX, 0x1f
00101748  SHR    EAX, 0x1f
0010174b  ADD    EDX, EAX
0010174d  AND    EDX, 0x1
00101750  SUB    EDX, EAX
00101752  MOV    EAX, EDX
00101754  POP    RBP
00101755  RET

; ===== Empty stub functions (push rbp; nop; pop rbp; ret), size=7 each =====
; FUN_00101756
00101756  PUSH RBP
00101757  MOV  RBP, RSP
0010175a  NOP
0010175b  POP  RBP
0010175c  RET
; FUN_0010175d
0010175d  PUSH RBP
0010175e  MOV  RBP, RSP
00101761  NOP
00101762  POP  RBP
00101763  RET
; FUN_00101764
00101764  PUSH RBP
00101765  MOV  RBP, RSP
00101768  NOP
00101769  POP  RBP
0010176a  RET
; FUN_0010176b
0010176b  PUSH RBP
0010176c  MOV  RBP, RSP
0010176f  NOP
00101770  POP  RBP
00101771  RET
; FUN_00101772
00101772  PUSH RBP
00101773  MOV  RBP, RSP
00101776  NOP
00101777  POP  RBP
00101778  RET
; FUN_00101779
00101779  PUSH RBP
0010177a  MOV  RBP, RSP
0010177d  NOP
0010177e  POP  RBP
0010177f  RET
; FUN_00101780
00101780  PUSH RBP
00101781  MOV  RBP, RSP
00101784  NOP
00101785  POP  RBP
00101786  RET
; FUN_00101787
00101787  PUSH RBP
00101788  MOV  RBP, RSP
0010178b  NOP
0010178c  POP  RBP
0010178d  RET
; FUN_0010178e
0010178e  PUSH RBP
0010178f  MOV  RBP, RSP
00101792  NOP
00101793  POP  RBP
00101794  RET
; FUN_00101795
00101795  PUSH RBP
00101796  MOV  RBP, RSP
00101799  NOP
0010179a  POP  RBP
0010179b  RET
; FUN_0010179c
0010179c  PUSH RBP
0010179d  MOV  RBP, RSP
001017a0  NOP
001017a1  POP  RBP
001017a2  RET
; FUN_001017a3
001017a3  PUSH RBP
001017a4  MOV  RBP, RSP
001017a7  NOP
001017a8  POP  RBP
001017a9  RET
; FUN_001017aa
001017aa  PUSH RBP
001017ab  MOV  RBP, RSP
001017ae  NOP
001017af  POP  RBP
001017b0  RET
; FUN_001017b1
001017b1  PUSH RBP
001017b2  MOV  RBP, RSP
001017b5  NOP
001017b6  POP  RBP
001017b7  RET
; FUN_001017b8
001017b8  PUSH RBP
001017b9  MOV  RBP, RSP
001017bc  NOP
001017bd  POP  RBP
001017be  RET
; FUN_001017bf
001017bf  PUSH RBP
001017c0  MOV  RBP, RSP
001017c3  NOP
001017c4  POP  RBP
001017c5  RET
; FUN_001017c6
001017c6  PUSH RBP
001017c7  MOV  RBP, RSP
001017ca  NOP
001017cb  POP  RBP
001017cc  RET
; FUN_001017cd
001017cd  PUSH RBP
001017ce  MOV  RBP, RSP
001017d1  NOP
001017d2  POP  RBP
001017d3  RET

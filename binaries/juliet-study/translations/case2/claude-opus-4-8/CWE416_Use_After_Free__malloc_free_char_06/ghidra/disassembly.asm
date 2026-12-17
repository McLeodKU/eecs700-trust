; Raw disassembly as returned by Ghidra MCP (disassemble_function / disassemble_bytes).
; Binary: CWE416_Use_After_Free__malloc_free_char_06
; Format: ELF x86-64, little-endian, PIE, base 0x00100000.
; NO decompiler output was used. Instruction-level views only.
; Application-defined functions first, then CRT/compiler-generated stubs examined.
; =====================================================================

; ---- main  (FUN_00101288) ----
00101288  PUSH RBP
00101289  MOV RBP,RSP
0010128c  SUB RSP,0x10
00101290  MOV dword ptr [RBP + -0x4],EDI
00101293  MOV qword ptr [RBP + -0x10],RSI
00101297  MOV EDI,0x0
0010129c  CALL 0x001010a0            ; time
001012a1  MOV EDI,EAX
001012a3  CALL 0x00101080            ; srand
001012a8  LEA RAX,[0x102008]         ; "Calling bad()..."
001012af  MOV RDI,RAX
001012b2  CALL 0x001012d7            ; printLine
001012b7  MOV EAX,0x0
001012bc  CALL 0x00101209            ; bad
001012c1  LEA RAX,[0x102019]         ; "Finished bad()"
001012c8  MOV RDI,RAX
001012cb  CALL 0x001012d7            ; printLine
001012d0  MOV EAX,0x0
001012d5  LEAVE
001012d6  RET

; ---- bad  (FUN_00101209) ----
00101209  PUSH RBP
0010120a  MOV RBP,RSP
0010120d  SUB RSP,0x10
00101211  MOV qword ptr [RBP + -0x8],0x0      ; data = NULL
00101219  MOV EAX,0x5
0010121e  CMP EAX,0x5                          ; if (STATIC_CONST_FIVE==5)
00101221  JNZ 0x0010126f
00101223  MOV EDI,0x64                         ; 100
00101228  CALL 0x001010b0                      ; malloc(100)
0010122d  MOV qword ptr [RBP + -0x8],RAX
00101231  CMP qword ptr [RBP + -0x8],0x0
00101236  JNZ 0x00101242
00101238  MOV EDI,0xffffffff
0010123d  CALL 0x001010e0                      ; exit(-1)
00101242  MOV RAX,qword ptr [RBP + -0x8]
00101246  MOV EDX,0x63                         ; 99
0010124b  MOV ESI,0x41                         ; 'A'
00101250  MOV RDI,RAX
00101253  CALL 0x00101070                      ; memset(data,'A',99)
00101258  MOV RAX,qword ptr [RBP + -0x8]
0010125c  ADD RAX,0x63                         ; &data[99]
00101260  MOV byte ptr [RAX],0x0               ; data[99] = '\0'
00101263  MOV RAX,qword ptr [RBP + -0x8]
00101267  MOV RDI,RAX
0010126a  CALL 0x00101030                      ; free(data)   <-- data dangling
0010126f  MOV EAX,0x5
00101274  CMP EAX,0x5                          ; if (STATIC_CONST_FIVE==5)
00101277  JNZ 0x00101285
00101279  MOV RAX,qword ptr [RBP + -0x8]
0010127d  MOV RDI,RAX
00101280  CALL 0x001012d7                      ; printLine(data)  <-- USE AFTER FREE
00101285  NOP
00101286  LEAVE
00101287  RET

; ---- printLine  (FUN_001012d7)  puts(line) if line != NULL ----
001012d7  PUSH RBP
001012d8  MOV RBP,RSP
001012db  SUB RSP,0x10
001012df  MOV qword ptr [RBP + -0x8],RDI
001012e3  CMP qword ptr [RBP + -0x8],0x0
001012e8  JZ 0x001012f6
001012ea  MOV RAX,qword ptr [RBP + -0x8]
001012ee  MOV RDI,RAX
001012f1  CALL 0x00101040                      ; puts
001012f6  NOP
001012f7  LEAVE
001012f8  RET

; ---- printWLine  (FUN_001012f9)  wprintf(L"%ls\n", line) ----
001012f9  PUSH RBP
001012fa  MOV RBP,RSP
001012fd  SUB RSP,0x10
00101301  MOV qword ptr [RBP + -0x8],RDI
00101305  CMP qword ptr [RBP + -0x8],0x0
0010130a  JZ 0x00101327
0010130c  MOV RAX,qword ptr [RBP + -0x8]
00101310  MOV RSI,RAX
00101313  LEA RAX,[0x102028]                   ; L"%ls\n"
0010131a  MOV RDI,RAX
0010131d  MOV EAX,0x0
00101322  CALL 0x001010c0                      ; wprintf
00101327  NOP
00101328  LEAVE
00101329  RET

; ---- printIntLine  (FUN_0010132a)  printf("%d\n", i) ----
0010132a  PUSH RBP
0010132b  MOV RBP,RSP
0010132e  SUB RSP,0x10
00101332  MOV dword ptr [RBP + -0x4],EDI
00101335  MOV EAX,dword ptr [RBP + -0x4]
00101338  MOV ESI,EAX
0010133a  LEA RAX,[0x10203c]                    ; "%d\n"
00101341  MOV RDI,RAX
00101344  MOV EAX,0x0
00101349  CALL 0x00101060                       ; printf
0010134e  NOP
0010134f  LEAVE
00101350  RET

; ---- printShortLine  (FUN_00101351)  printf("%hd\n", (short)s) ----
00101351  PUSH RBP
00101352  MOV RBP,RSP
00101355  SUB RSP,0x10
00101359  MOV EAX,EDI
0010135b  MOV word ptr [RBP + -0x4],AX
0010135f  MOVSX EAX,word ptr [RBP + -0x4]
00101363  MOV ESI,EAX
00101365  LEA RAX,[0x102040]                    ; "%hd\n"
0010136c  MOV RDI,RAX
0010136f  MOV EAX,0x0
00101374  CALL 0x00101060                       ; printf
00101379  NOP
0010137a  LEAVE
0010137b  RET

; ---- printFloatLine  (FUN_0010137c)  printf("%f\n", (double)f) ----
0010137c  PUSH RBP
0010137d  MOV RBP,RSP
00101380  SUB RSP,0x10
00101384  MOVSS dword ptr [RBP + -0x4],XMM0
00101389  PXOR XMM1,XMM1
0010138d  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
00101392  MOVQ RAX,XMM1
00101397  MOVQ XMM0,RAX
0010139c  LEA RAX,[0x102045]                    ; "%f\n"
001013a3  MOV RDI,RAX
001013a6  MOV EAX,0x1
001013ab  CALL 0x00101060                       ; printf
001013b0  NOP
001013b1  LEAVE
001013b2  RET

; ---- printLongLine  (FUN_001013b3)  printf("%ld\n", l) ----
001013b3  PUSH RBP
001013b4  MOV RBP,RSP
001013b7  SUB RSP,0x10
001013bb  MOV qword ptr [RBP + -0x8],RDI
001013bf  MOV RAX,qword ptr [RBP + -0x8]
001013c3  MOV RSI,RAX
001013c6  LEA RAX,[0x102049]                    ; "%ld\n"
001013cd  MOV RDI,RAX
001013d0  MOV EAX,0x0
001013d5  CALL 0x00101060                       ; printf
001013da  NOP
001013db  LEAVE
001013dc  RET

; ---- printLongLongLine  (FUN_001013dd)  printf("%ld\n", ll) ----
001013dd  PUSH RBP
001013de  MOV RBP,RSP
001013e1  SUB RSP,0x10
001013e5  MOV qword ptr [RBP + -0x8],RDI
001013e9  MOV RAX,qword ptr [RBP + -0x8]
001013ed  MOV RSI,RAX
001013f0  LEA RAX,[0x102049]                    ; "%ld\n"
001013f7  MOV RDI,RAX
001013fa  MOV EAX,0x0
001013ff  CALL 0x00101060                       ; printf
00101404  NOP
00101405  LEAVE
00101406  RET

; ---- printSizeTLine  (FUN_00101407)  printf("%zu\n", st) ----
00101407  PUSH RBP
00101408  MOV RBP,RSP
0010140b  SUB RSP,0x10
0010140f  MOV qword ptr [RBP + -0x8],RDI
00101413  MOV RAX,qword ptr [RBP + -0x8]
00101417  MOV RSI,RAX
0010141a  LEA RAX,[0x10204e]                    ; "%zu\n"
00101421  MOV RDI,RAX
00101424  MOV EAX,0x0
00101429  CALL 0x00101060                       ; printf
0010142e  NOP
0010142f  LEAVE
00101430  RET

; ---- printHexCharLine (signed)  (FUN_00101431)  printf("%02x\n",(signed char)c) ----
00101431  PUSH RBP
00101432  MOV RBP,RSP
00101435  SUB RSP,0x10
00101439  MOV EAX,EDI
0010143b  MOV byte ptr [RBP + -0x4],AL
0010143e  MOVSX EAX,byte ptr [RBP + -0x4]
00101442  MOV ESI,EAX
00101444  LEA RAX,[0x102053]                    ; "%02x\n"
0010144b  MOV RDI,RAX
0010144e  MOV EAX,0x0
00101453  CALL 0x00101060                       ; printf
00101458  NOP
00101459  LEAVE
0010145a  RET

; ---- printWcharLine  (FUN_0010145b)  printf("%ls\n", {wc,0}) ----
0010145b  PUSH RBP
0010145c  MOV RBP,RSP
0010145f  SUB RSP,0x20
00101463  MOV dword ptr [RBP + -0x14],EDI
00101466  MOV EAX,dword ptr [RBP + -0x14]
00101469  MOV dword ptr [RBP + -0x8],EAX        ; wchar[0]=wc
0010146c  MOV dword ptr [RBP + -0x4],0x0        ; wchar[1]=0
00101473  LEA RAX,[RBP + -0x8]
00101477  MOV RSI,RAX
0010147a  LEA RAX,[0x102059]                    ; "%ls\n"
00101481  MOV RDI,RAX
00101484  MOV EAX,0x0
00101489  CALL 0x00101060                       ; printf
0010148e  NOP
0010148f  LEAVE
00101490  RET

; ---- printUnsignedLine  (FUN_00101491)  printf("%u\n", u) ----
00101491  PUSH RBP
00101492  MOV RBP,RSP
00101495  SUB RSP,0x10
00101499  MOV dword ptr [RBP + -0x4],EDI
0010149c  MOV EAX,dword ptr [RBP + -0x4]
0010149f  MOV ESI,EAX
001014a1  LEA RAX,[0x10205e]                    ; "%u\n"
001014a8  MOV RDI,RAX
001014ab  MOV EAX,0x0
001014b0  CALL 0x00101060                       ; printf
001014b5  NOP
001014b6  LEAVE
001014b7  RET

; ---- printHexCharLine (unsigned)  (FUN_001014b8)  printf("%02x\n",(unsigned char)c) ----
001014b8  PUSH RBP
001014b9  MOV RBP,RSP
001014bc  SUB RSP,0x10
001014c0  MOV EAX,EDI
001014c2  MOV byte ptr [RBP + -0x4],AL
001014c5  MOVZX EAX,byte ptr [RBP + -0x4]
001014c9  MOV ESI,EAX
001014cb  LEA RAX,[0x102053]                    ; "%02x\n"
001014d2  MOV RDI,RAX
001014d5  MOV EAX,0x0
001014da  CALL 0x00101060                       ; printf
001014df  NOP
001014e0  LEAVE
001014e1  RET

; ---- printDoubleLine  (FUN_001014e2)  printf("%g\n", d) ----
001014e2  PUSH RBP
001014e3  MOV RBP,RSP
001014e6  SUB RSP,0x10
001014ea  MOVSD qword ptr [RBP + -0x8],XMM0
001014ef  MOV RAX,qword ptr [RBP + -0x8]
001014f3  MOVQ XMM0,RAX
001014f8  LEA RAX,[0x102062]                    ; "%g\n"
001014ff  MOV RDI,RAX
00101502  MOV EAX,0x1
00101507  CALL 0x00101060                       ; printf
0010150c  NOP
0010150d  LEAVE
0010150e  RET

; ---- printTwoIntsLine (printIntLine-pair)  (FUN_0010150f)  printf("%d -- %d\n", p[0], p[1]) ----
0010150f  PUSH RBP
00101510  MOV RBP,RSP
00101513  SUB RSP,0x10
00101517  MOV qword ptr [RBP + -0x8],RDI
0010151b  MOV RAX,qword ptr [RBP + -0x8]
0010151f  MOV EDX,dword ptr [RAX + 0x4]         ; p[1]
00101522  MOV RAX,qword ptr [RBP + -0x8]
00101526  MOV EAX,dword ptr [RAX]               ; p[0]
00101528  MOV ESI,EAX
0010152a  LEA RAX,[0x102066]                    ; "%d -- %d\n"
00101531  MOV RDI,RAX
00101534  MOV EAX,0x0
00101539  CALL 0x00101060                       ; printf
0010153e  NOP
0010153f  LEAVE
00101540  RET

; ---- printBytesLine  (FUN_00101541)  for i<n: printf("%02x", b[i]); puts(tail) ----
00101541  PUSH RBP
00101542  MOV RBP,RSP
00101545  SUB RSP,0x20
00101549  MOV qword ptr [RBP + -0x18],RDI       ; bytes
0010154d  MOV qword ptr [RBP + -0x20],RSI       ; count
00101551  MOV qword ptr [RBP + -0x8],0x0        ; i=0
00101559  JMP 0x00101587
0010155b  MOV RDX,qword ptr [RBP + -0x18]
0010155f  MOV RAX,qword ptr [RBP + -0x8]
00101563  ADD RAX,RDX
00101566  MOVZX EAX,byte ptr [RAX]
00101569  MOVZX EAX,AL
0010156c  MOV ESI,EAX
0010156e  LEA RAX,[0x102070]                    ; "%02x"
00101575  MOV RDI,RAX
00101578  MOV EAX,0x0
0010157d  CALL 0x00101060                       ; printf
00101582  ADD qword ptr [RBP + -0x8],0x1
00101587  MOV RAX,qword ptr [RBP + -0x8]
0010158b  CMP RAX,qword ptr [RBP + -0x20]
0010158f  JC 0x0010155b
00101591  LEA RAX,[0x102075]                    ; tail string
00101598  MOV RDI,RAX
0010159b  CALL 0x00101040                       ; puts
001015a0  NOP
001015a1  LEAVE
001015a2  RET

; ---- decodeHexChars  (FUN_001015a3)  sscanf("%02x")+isxdigit loop, dest char ----
001015a3  PUSH RBP
001015a4  MOV RBP,RSP
001015a7  SUB RSP,0x30
001015ab  MOV qword ptr [RBP + -0x18],RDI       ; bytes (dest)
001015af  MOV qword ptr [RBP + -0x20],RSI       ; numBytes
001015b3  MOV qword ptr [RBP + -0x28],RDX       ; hex (src)
001015b7  MOV qword ptr [RBP + -0x8],0x0        ; i=0
001015bf  JMP 0x00101606
001015c1  MOV RAX,qword ptr [RBP + -0x8]
001015c5  LEA RDX,[RAX + RAX*0x1]               ; i*2
001015c9  MOV RAX,qword ptr [RBP + -0x28]
001015cd  LEA RCX,[RDX + RAX*0x1]               ; &hex[i*2]
001015d1  LEA RAX,[RBP + -0xc]
001015d5  MOV RDX,RAX
001015d8  LEA RAX,[0x102070]                    ; "%02x"
001015df  MOV RSI,RAX
001015e2  MOV RDI,RCX
001015e5  MOV EAX,0x0
001015ea  CALL 0x001010d0                       ; __isoc99_sscanf
001015ef  MOV ECX,dword ptr [RBP + -0xc]
001015f2  MOV RDX,qword ptr [RBP + -0x18]
001015f6  MOV RAX,qword ptr [RBP + -0x8]
001015fa  ADD RAX,RDX
001015fd  MOV EDX,ECX
001015ff  MOV byte ptr [RAX],DL                 ; bytes[i] = value
00101601  ADD qword ptr [RBP + -0x8],0x1
00101606  MOV RAX,qword ptr [RBP + -0x8]
0010160a  CMP RAX,qword ptr [RBP + -0x20]
0010160e  JNC 0x0010167d
00101610  CALL 0x00101100                       ; __ctype_b_loc
00101615  MOV RAX,qword ptr [RAX]
00101618  MOV RDX,qword ptr [RBP + -0x8]
0010161c  LEA RCX,[RDX + RDX*0x1]
00101620  MOV RDX,qword ptr [RBP + -0x28]
00101624  ADD RDX,RCX
00101627  MOVZX EDX,byte ptr [RDX]
0010162a  MOVSX RDX,DL
0010162e  ADD RDX,RDX
00101631  ADD RAX,RDX
00101634  MOVZX EAX,word ptr [RAX]
00101637  MOVZX EAX,AX
0010163a  AND EAX,0x1000                        ; _ISxdigit
0010163f  TEST EAX,EAX
00101641  JZ 0x0010167d
00101643  CALL 0x00101100                       ; __ctype_b_loc
00101648  MOV RAX,qword ptr [RAX]
0010164b  MOV RDX,qword ptr [RBP + -0x8]
0010164f  ADD RDX,RDX
00101652  LEA RCX,[RDX + 0x1]
00101656  MOV RDX,qword ptr [RBP + -0x28]
0010165a  ADD RDX,RCX
0010165d  MOVZX EDX,byte ptr [RDX]
00101660  MOVSX RDX,DL
00101664  ADD RDX,RDX
00101667  ADD RAX,RDX
0010166a  MOVZX EAX,word ptr [RAX]
0010166d  MOVZX EAX,AX
00101670  AND EAX,0x1000                        ; _ISxdigit
00101675  TEST EAX,EAX
00101677  JNZ 0x001015c1
0010167d  MOV RAX,qword ptr [RBP + -0x8]
00101681  LEAVE
00101682  RET

; ---- decodeHexWChars  (FUN_00101683)  swscanf("%02x")+iswxdigit loop, dest wchar ----
00101683  PUSH RBP
00101684  MOV RBP,RSP
00101687  SUB RSP,0x30
0010168b  MOV qword ptr [RBP + -0x18],RDI
0010168f  MOV qword ptr [RBP + -0x20],RSI
00101693  MOV qword ptr [RBP + -0x28],RDX
00101697  MOV qword ptr [RBP + -0x8],0x0
0010169f  JMP 0x001016ea
001016a1  MOV RAX,qword ptr [RBP + -0x8]
001016a5  LEA RDX,[RAX*0x8]
001016ad  MOV RAX,qword ptr [RBP + -0x28]
001016b1  LEA RCX,[RDX + RAX*0x1]
001016b5  LEA RAX,[RBP + -0xc]
001016b9  MOV RDX,RAX
001016bc  LEA RAX,[0x102078]                    ; L"%02x"
001016c3  MOV RSI,RAX
001016c6  MOV RDI,RCX
001016c9  MOV EAX,0x0
001016ce  CALL 0x00101090                       ; __isoc99_swscanf
001016d3  MOV ECX,dword ptr [RBP + -0xc]
001016d6  MOV RDX,qword ptr [RBP + -0x18]
001016da  MOV RAX,qword ptr [RBP + -0x8]
001016de  ADD RAX,RDX
001016e1  MOV EDX,ECX
001016e3  MOV byte ptr [RAX],DL
001016e5  ADD qword ptr [RBP + -0x8],0x1
001016ea  MOV RAX,qword ptr [RBP + -0x8]
001016ee  CMP RAX,qword ptr [RBP + -0x20]
001016f2  JNC 0x00101738
001016f4  MOV RAX,qword ptr [RBP + -0x8]
001016f8  LEA RDX,[RAX*0x8]
00101700  MOV RAX,qword ptr [RBP + -0x28]
00101704  ADD RAX,RDX
00101707  MOV EAX,dword ptr [RAX]
00101709  MOV EDI,EAX
0010170b  CALL 0x00101050                       ; iswxdigit
00101710  TEST EAX,EAX
00101712  JZ 0x00101738
00101714  MOV RAX,qword ptr [RBP + -0x8]
00101718  SHL RAX,0x3
0010171c  LEA RDX,[RAX + 0x4]
00101720  MOV RAX,qword ptr [RBP + -0x28]
00101724  ADD RAX,RDX
00101727  MOV EAX,dword ptr [RAX]
00101729  MOV EDI,EAX
0010172b  CALL 0x00101050                       ; iswxdigit
00101730  TEST EAX,EAX
00101732  JNZ 0x001016a1
00101738  MOV RAX,qword ptr [RBP + -0x8]
0010173c  LEAVE
0010173d  RET

; ---- globalReturnsTrue  (FUN_0010173e)  return 1 ----
0010173e  PUSH RBP
0010173f  MOV RBP,RSP
00101742  MOV EAX,0x1
00101747  POP RBP
00101748  RET

; ---- globalReturnsFalse  (FUN_00101749)  return 0 ----
00101749  PUSH RBP
0010174a  MOV RBP,RSP
0010174d  MOV EAX,0x0
00101752  POP RBP
00101753  RET

; ---- globalReturnsTrueOrFalse  (FUN_00101754)  return rand() % 2 ----
00101754  PUSH RBP
00101755  MOV RBP,RSP
00101758  CALL 0x001010f0                       ; rand
0010175d  MOV EDX,EAX
0010175f  MOV EAX,EDX
00101761  SAR EAX,0x1f
00101764  SHR EAX,0x1f
00101767  ADD EDX,EAX
00101769  AND EDX,0x1
0010176c  SUB EDX,EAX
0010176e  MOV EAX,EDX
00101770  POP RBP
00101771  RET

; ---- 18 empty functions (FUN_00101772 .. FUN_001017e9) ----
; Each is an identical empty body: PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET
; Addresses: 00101772 00101779 00101780 00101787 0010178e 00101795 0010179c
;            001017a3 001017aa 001017b1 001017b8 001017bf 001017c6 001017cd
;            001017d4 001017db 001017e2 001017e9
00101772  PUSH RBP
00101773  MOV RBP,RSP
00101776  NOP
00101777  POP RBP
00101778  RET
; ... (remaining 17 are byte-identical empty functions at the addresses listed above)

; =====================================================================
; CRT / compiler-generated stubs (NOT application-defined; examined only
; to confirm classification and to find main via entry).
; ---- entry / _start  (FUN_00101120) ----
00101120  XOR EBP,EBP
00101122  MOV R9,RDX
00101125  POP RSI
00101126  MOV RDX,RSP
00101129  AND RSP,-0x10
0010112d  PUSH RAX
0010112e  PUSH RSP
0010112f  XOR R8D,R8D
00101132  XOR ECX,ECX
00101134  LEA RDI,[0x101288]        ; main
0010113b  CALL qword ptr [0x00103fc0] ; __libc_start_main
00101141  HLT

; ---- PLT[0] trampoline (FUN_00101020) ----
00101020  PUSH qword ptr [0x00103ff0]
00101026  JMP qword ptr [0x00103ff8]

; ---- deregister_tm_clones (FUN_00101150) ----
00101150  LEA RDI,[0x104088]
00101157  LEA RAX,[0x104088]
0010115e  CMP RAX,RDI
00101161  JZ 0x00101178
00101163  MOV RAX,qword ptr [0x00103fc8]
0010116a  TEST RAX,RAX
0010116d  JZ 0x00101178
0010116f  JMP RAX
00101178  RET

; ---- register_tm_clones (FUN_00101180) ----
00101180  LEA RDI,[0x104088]
00101187  LEA RSI,[0x104088]
0010118e  SUB RSI,RDI
00101191  MOV RAX,RSI
00101194  SHR RSI,0x3f
00101198  SAR RAX,0x3
0010119c  ADD RSI,RAX
0010119f  SAR RSI,0x1
001011a2  JZ 0x001011b8
001011a4  MOV RAX,qword ptr [0x00103fd8]
001011ab  TEST RAX,RAX
001011ae  JZ 0x001011b8
001011b0  JMP RAX
001011b8  RET

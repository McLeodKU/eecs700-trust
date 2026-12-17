; BugSpray Q2 Case 2 — raw Ghidra disassembly (evidence record, NOT a translation step)
; Binary: CWE127_Buffer_Underread__CWE839_negative_07  (x86:LE:64, GCC)
; Source: Ghidra MCP disassemble_function (no decompiler used).
; Only application-defined functions are listed. CRT/runtime stubs (_start/entry,
; _DT_INIT, _DT_FINI, PLT-0 @0x101020, register_tm_clones @0x101110,
; __do_global_dtors_aux @0x101140, _FINI_0, _INIT_0) and import thunks are omitted.
; 18 empty no-op functions (PUSH RBP; NOP; POP RBP; RET) at 0x10171a..0x101791 are
; summarized at the end; they have no observable behavior and no source mapping.

;===================================================================
; FUN_001011c9  bad()
;===================================================================
001011c9 PUSH RBP
001011ca MOV RBP,RSP
001011cd SUB RSP,0x30
001011d1 MOV dword ptr [RBP + -0x4],0xffffffff        ; data = -1
001011d8 MOV EAX,dword ptr [0x00104060]               ; staticFive
001011de CMP EAX,0x5
001011e1 JNZ 0x001011ea
001011e3 MOV dword ptr [RBP + -0x4],0xfffffffb         ; data = -5
001011ea MOV EAX,dword ptr [0x00104060]               ; staticFive
001011f0 CMP EAX,0x5
001011f3 JNZ 0x0010122d
001011f5 PXOR XMM0,XMM0
001011f9 MOVAPS xmmword ptr [RBP + -0x30],XMM0         ; int buffer[10] = {0}
001011fd MOVAPS xmmword ptr [RBP + -0x20],XMM0
00101201 MOVQ qword ptr [RBP + -0x10],XMM0
00101206 CMP dword ptr [RBP + -0x4],0x9                ; signed compare data > 9
0010120a JG 0x0010121e
0010120c MOV EAX,dword ptr [RBP + -0x4]
0010120f CDQE
00101211 MOV EAX,dword ptr [RBP + RAX*0x4 + -0x30]     ; buffer[data]  (data=-5 underread)
00101215 MOV EDI,EAX
00101217 CALL 0x001012d2                               ; printIntLine
0010121c JMP 0x0010122d
0010121e LEA RAX,[0x102008]                            ; "ERROR: Array index is too big."
00101225 MOV RDI,RAX
00101228 CALL 0x0010127f                               ; printLine
0010122d NOP
0010122e LEAVE
0010122f RET

;===================================================================
; FUN_00101230  main()
;===================================================================
00101230 PUSH RBP
00101231 MOV RBP,RSP
00101234 SUB RSP,0x10
00101238 MOV dword ptr [RBP + -0x4],EDI
0010123b MOV qword ptr [RBP + -0x10],RSI
0010123f MOV EDI,0x0
00101244 CALL 0x00101080                               ; time(NULL)
00101249 MOV EDI,EAX
0010124b CALL 0x00101060                               ; srand
00101250 LEA RAX,[0x102027]                            ; "Calling bad()..."
00101257 MOV RDI,RAX
0010125a CALL 0x0010127f                               ; printLine
0010125f MOV EAX,0x0
00101264 CALL 0x001011c9                               ; bad()
00101269 LEA RAX,[0x102038]                            ; "Finished bad()"
00101270 MOV RDI,RAX
00101273 CALL 0x0010127f                               ; printLine
00101278 MOV EAX,0x0
0010127d LEAVE
0010127e RET

;===================================================================
; FUN_0010127f  printLine(char*)  ->  if(line) puts(line)
;===================================================================
0010127f PUSH RBP
00101280 MOV RBP,RSP
00101283 SUB RSP,0x10
00101287 MOV qword ptr [RBP + -0x8],RDI
0010128b CMP qword ptr [RBP + -0x8],0x0
00101290 JZ 0x0010129e
00101292 MOV RAX,qword ptr [RBP + -0x8]
00101296 MOV RDI,RAX
00101299 CALL 0x00101030                               ; puts
0010129e NOP
0010129f LEAVE
001012a0 RET

;===================================================================
; FUN_001012a1  printWLine(wchar_t*)  ->  if(line) wprintf(L"%ls\n", line)
;===================================================================
001012a1 PUSH RBP
001012a2 MOV RBP,RSP
001012a5 SUB RSP,0x10
001012a9 MOV qword ptr [RBP + -0x8],RDI
001012ad CMP qword ptr [RBP + -0x8],0x0
001012b2 JZ 0x001012cf
001012b4 MOV RAX,qword ptr [RBP + -0x8]
001012b8 MOV RSI,RAX
001012bb LEA RAX,[0x102048]                            ; L"%ls\n"
001012c2 MOV RDI,RAX
001012c5 MOV EAX,0x0
001012ca CALL 0x00101090                               ; wprintf
001012cf NOP
001012d0 LEAVE
001012d1 RET

;===================================================================
; FUN_001012d2  printIntLine(int)  ->  printf("%d\n", n)
;===================================================================
001012d2 PUSH RBP
001012d3 MOV RBP,RSP
001012d6 SUB RSP,0x10
001012da MOV dword ptr [RBP + -0x4],EDI
001012dd MOV EAX,dword ptr [RBP + -0x4]
001012e0 MOV ESI,EAX
001012e2 LEA RAX,[0x10205c]                            ; "%d\n"
001012e9 MOV RDI,RAX
001012ec MOV EAX,0x0
001012f1 CALL 0x00101050                               ; printf
001012f6 NOP
001012f7 LEAVE
001012f8 RET

;===================================================================
; FUN_001012f9  printShortLine(short)  ->  printf("%hd\n", n)   fmt 0x102060
;===================================================================
001012f9 PUSH RBP
001012fa MOV RBP,RSP
001012fd SUB RSP,0x10
00101301 MOV EAX,EDI
00101303 MOV word ptr [RBP + -0x4],AX
00101307 MOVSX EAX,word ptr [RBP + -0x4]
0010130b MOV ESI,EAX
0010130d LEA RAX,[0x102060]
00101314 MOV RDI,RAX
00101317 MOV EAX,0x0
0010131c CALL 0x00101050
00101321 NOP
00101322 LEAVE
00101323 RET

;===================================================================
; FUN_00101324  printFloatLine(float)  ->  printf("%f\n", (double)f)  fmt 0x102065
;===================================================================
00101324 PUSH RBP
00101325 MOV RBP,RSP
00101328 SUB RSP,0x10
0010132c MOVSS dword ptr [RBP + -0x4],XMM0
00101331 PXOR XMM1,XMM1
00101335 CVTSS2SD XMM1,dword ptr [RBP + -0x4]
0010133a MOVQ RAX,XMM1
0010133f MOVQ XMM0,RAX
00101344 LEA RAX,[0x102065]
0010134b MOV RDI,RAX
0010134e MOV EAX,0x1
00101353 CALL 0x00101050
00101358 NOP
00101359 LEAVE
0010135a RET

;===================================================================
; FUN_0010135b  printLongLine(long)  ->  printf("%ld\n", n)  fmt 0x102069
;===================================================================
0010135b PUSH RBP
0010135c MOV RBP,RSP
0010135f SUB RSP,0x10
00101363 MOV qword ptr [RBP + -0x8],RDI
00101367 MOV RAX,qword ptr [RBP + -0x8]
0010136b MOV RSI,RAX
0010136e LEA RAX,[0x102069]
00101375 MOV RDI,RAX
00101378 MOV EAX,0x0
0010137d CALL 0x00101050
00101382 NOP
00101383 LEAVE
00101384 RET

;===================================================================
; FUN_00101385  printLongLongLine(long long)  ->  printf("%ld\n", n)  fmt 0x102069
;===================================================================
00101385 PUSH RBP
00101386 MOV RBP,RSP
00101389 SUB RSP,0x10
0010138d MOV qword ptr [RBP + -0x8],RDI
00101391 MOV RAX,qword ptr [RBP + -0x8]
00101395 MOV RSI,RAX
00101398 LEA RAX,[0x102069]
0010139f MOV RDI,RAX
001013a2 MOV EAX,0x0
001013a7 CALL 0x00101050
001013ac NOP
001013ad LEAVE
001013ae RET

;===================================================================
; FUN_001013af  printSizeTLine(size_t)  ->  printf("%zu\n", n)  fmt 0x10206e
;===================================================================
001013af PUSH RBP
001013b0 MOV RBP,RSP
001013b3 SUB RSP,0x10
001013b7 MOV qword ptr [RBP + -0x8],RDI
001013bb MOV RAX,qword ptr [RBP + -0x8]
001013bf MOV RSI,RAX
001013c2 LEA RAX,[0x10206e]
001013c9 MOV RDI,RAX
001013cc MOV EAX,0x0
001013d1 CALL 0x00101050
001013d6 NOP
001013d7 LEAVE
001013d8 RET

;===================================================================
; FUN_001013d9  printHexCharLine(signed char)  ->  printf("%02x\n", c)  fmt 0x102073
;===================================================================
001013d9 PUSH RBP
001013da MOV RBP,RSP
001013dd SUB RSP,0x10
001013e1 MOV EAX,EDI
001013e3 MOV byte ptr [RBP + -0x4],AL
001013e6 MOVSX EAX,byte ptr [RBP + -0x4]
001013ea MOV ESI,EAX
001013ec LEA RAX,[0x102073]
001013f3 MOV RDI,RAX
001013f6 MOV EAX,0x0
001013fb CALL 0x00101050
00101400 NOP
00101401 LEAVE
00101402 RET

;===================================================================
; FUN_00101403  printWcharLine(wchar_t)  ->  printf("%ls\n", &{wc,0})  fmt 0x102079
;===================================================================
00101403 PUSH RBP
00101404 MOV RBP,RSP
00101407 SUB RSP,0x20
0010140b MOV dword ptr [RBP + -0x14],EDI
0010140e MOV EAX,dword ptr [RBP + -0x14]
00101411 MOV dword ptr [RBP + -0x8],EAX
00101414 MOV dword ptr [RBP + -0x4],0x0
0010141b LEA RAX,[RBP + -0x8]
0010141f MOV RSI,RAX
00101422 LEA RAX,[0x102079]
00101429 MOV RDI,RAX
0010142c MOV EAX,0x0
00101431 CALL 0x00101050
00101436 NOP
00101437 LEAVE
00101438 RET

;===================================================================
; FUN_00101439  printUnsignedLine(unsigned)  ->  printf("%u\n", n)  fmt 0x10207e
;===================================================================
00101439 PUSH RBP
0010143a MOV RBP,RSP
0010143d SUB RSP,0x10
00101441 MOV dword ptr [RBP + -0x4],EDI
00101444 MOV EAX,dword ptr [RBP + -0x4]
00101447 MOV ESI,EAX
00101449 LEA RAX,[0x10207e]
00101450 MOV RDI,RAX
00101453 MOV EAX,0x0
00101458 CALL 0x00101050
0010145d NOP
0010145e LEAVE
0010145f RET

;===================================================================
; FUN_00101460  printHexUnsignedCharLine(unsigned char)  ->  printf("%02x\n", c)  fmt 0x102073
;===================================================================
00101460 PUSH RBP
00101461 MOV RBP,RSP
00101464 SUB RSP,0x10
00101468 MOV EAX,EDI
0010146a MOV byte ptr [RBP + -0x4],AL
0010146d MOVZX EAX,byte ptr [RBP + -0x4]
00101471 MOV ESI,EAX
00101473 LEA RAX,[0x102073]
0010147a MOV RDI,RAX
0010147d MOV EAX,0x0
00101482 CALL 0x00101050
00101487 NOP
00101488 LEAVE
00101489 RET

;===================================================================
; FUN_0010148a  printDoubleLine(double)  ->  printf("%g\n", d)  fmt 0x102082
;===================================================================
0010148a PUSH RBP
0010148b MOV RBP,RSP
0010148e SUB RSP,0x10
00101492 MOVSD qword ptr [RBP + -0x8],XMM0
00101497 MOV RAX,qword ptr [RBP + -0x8]
0010149b MOVQ XMM0,RAX
001014a0 LEA RAX,[0x102082]
001014a7 MOV RDI,RAX
001014aa MOV EAX,0x1
001014af CALL 0x00101050
001014b4 NOP
001014b5 LEAVE
001014b6 RET

;===================================================================
; FUN_001014b7  printStructLine(struct{int a;int b;}*)  ->  printf("%d -- %d\n", a, b)  fmt 0x102086
;===================================================================
001014b7 PUSH RBP
001014b8 MOV RBP,RSP
001014bb SUB RSP,0x10
001014bf MOV qword ptr [RBP + -0x8],RDI
001014c3 MOV RAX,qword ptr [RBP + -0x8]
001014c7 MOV EDX,dword ptr [RAX + 0x4]
001014ca MOV RAX,qword ptr [RBP + -0x8]
001014ce MOV EAX,dword ptr [RAX]
001014d0 MOV ESI,EAX
001014d2 LEA RAX,[0x102086]
001014d9 MOV RDI,RAX
001014dc MOV EAX,0x0
001014e1 CALL 0x00101050
001014e6 NOP
001014e7 LEAVE
001014e8 RET

;===================================================================
; FUN_001014e9  printBytesLine(buf, len)  ->  for(i<len) printf("%02x", buf[i]); puts("")
;                 fmt "%02x" 0x102090 ; puts "" 0x102095
;===================================================================
001014e9 PUSH RBP
001014ea MOV RBP,RSP
001014ed SUB RSP,0x20
001014f1 MOV qword ptr [RBP + -0x18],RDI
001014f5 MOV qword ptr [RBP + -0x20],RSI
001014f9 MOV qword ptr [RBP + -0x8],0x0
00101501 JMP 0x0010152f
00101503 MOV RDX,qword ptr [RBP + -0x18]
00101507 MOV RAX,qword ptr [RBP + -0x8]
0010150b ADD RAX,RDX
0010150e MOVZX EAX,byte ptr [RAX]
00101511 MOVZX EAX,AL
00101514 MOV ESI,EAX
00101516 LEA RAX,[0x102090]
0010151d MOV RDI,RAX
00101520 MOV EAX,0x0
00101525 CALL 0x00101050                               ; printf("%02x", buf[i])
0010152a ADD qword ptr [RBP + -0x8],0x1
0010152f MOV RAX,qword ptr [RBP + -0x8]
00101533 CMP RAX,qword ptr [RBP + -0x20]
00101537 JC 0x00101503
00101539 LEA RAX,[0x102095]                            ; ""
00101540 MOV RDI,RAX
00101543 CALL 0x00101030                               ; puts("")
00101548 NOP
00101549 LEAVE
0010154a RET

;===================================================================
; FUN_0010154b  decodeHexChars(char* bytes, size_t numBytes, char* hex)
;                 sscanf(&hex[2i], "%02x", &v) fmt 0x102090 ; isxdigit via __ctype_b_loc
;===================================================================
0010154b PUSH RBP
0010154c MOV RBP,RSP
0010154f SUB RSP,0x30
00101553 MOV qword ptr [RBP + -0x18],RDI                ; bytes
00101557 MOV qword ptr [RBP + -0x20],RSI                ; numBytes
0010155b MOV qword ptr [RBP + -0x28],RDX                ; hex
0010155f MOV qword ptr [RBP + -0x8],0x0                 ; i = 0
00101567 JMP 0x001015ae
00101569 MOV RAX,qword ptr [RBP + -0x8]
0010156d LEA RDX,[RAX + RAX*0x1]                         ; 2*i
00101571 MOV RAX,qword ptr [RBP + -0x28]
00101575 LEA RCX,[RDX + RAX*0x1]                         ; &hex[2i]
00101579 LEA RAX,[RBP + -0xc]
0010157d MOV RDX,RAX
00101580 LEA RAX,[0x102090]                             ; "%02x"
00101587 MOV RSI,RAX
0010158a MOV RDI,RCX
0010158d MOV EAX,0x0
00101592 CALL 0x001010a0                                ; __isoc99_sscanf
00101597 MOV ECX,dword ptr [RBP + -0xc]
0010159a MOV RDX,qword ptr [RBP + -0x18]
0010159e MOV RAX,qword ptr [RBP + -0x8]
001015a2 ADD RAX,RDX
001015a5 MOV EDX,ECX
001015a7 MOV byte ptr [RAX],DL                           ; bytes[i] = (char)v
001015a9 ADD qword ptr [RBP + -0x8],0x1                  ; i++
001015ae MOV RAX,qword ptr [RBP + -0x8]
001015b2 CMP RAX,qword ptr [RBP + -0x20]
001015b6 JNC 0x00101625                                  ; i >= numBytes -> return
001015b8 CALL 0x001010c0                                ; __ctype_b_loc
001015bd MOV RAX,qword ptr [RAX]
001015c0 MOV RDX,qword ptr [RBP + -0x8]
001015c4 LEA RCX,[RDX + RDX*0x1]
001015c8 MOV RDX,qword ptr [RBP + -0x28]
001015cc ADD RDX,RCX
001015cf MOVZX EDX,byte ptr [RDX]
001015d2 MOVSX RDX,DL
001015d6 ADD RDX,RDX
001015d9 ADD RAX,RDX
001015dc MOVZX EAX,word ptr [RAX]
001015df MOVZX EAX,AX
001015e2 AND EAX,0x1000                                  ; _ISxdigit
001015e7 TEST EAX,EAX
001015e9 JZ 0x00101625
001015eb CALL 0x001010c0
001015f0 MOV RAX,qword ptr [RAX]
001015f3 MOV RDX,qword ptr [RBP + -0x8]
001015f7 ADD RDX,RDX
001015fa LEA RCX,[RDX + 0x1]
001015fe MOV RDX,qword ptr [RBP + -0x28]
00101602 ADD RDX,RCX
00101605 MOVZX EDX,byte ptr [RDX]
00101608 MOVSX RDX,DL
0010160c ADD RDX,RDX
0010160f ADD RAX,RDX
00101612 MOVZX EAX,word ptr [RAX]
00101615 MOVZX EAX,AX
00101618 AND EAX,0x1000
0010161d TEST EAX,EAX
0010161f JNZ 0x00101569
00101625 MOV RAX,qword ptr [RBP + -0x8]                  ; return i
00101629 LEAVE
0010162a RET

;===================================================================
; FUN_0010162b  decodeHexWChars(char* bytes, size_t numBytes, wchar_t* hex)
;                 swscanf(&hex[2i], L"%02x", &v) fmt 0x102098 ; iswxdigit
;===================================================================
0010162b PUSH RBP
0010162c MOV RBP,RSP
0010162f SUB RSP,0x30
00101633 MOV qword ptr [RBP + -0x18],RDI
00101637 MOV qword ptr [RBP + -0x20],RSI
0010163b MOV qword ptr [RBP + -0x28],RDX
0010163f MOV qword ptr [RBP + -0x8],0x0
00101647 JMP 0x00101692
00101649 MOV RAX,qword ptr [RBP + -0x8]
0010164d LEA RDX,[RAX*0x8]                               ; 2 wchar = 8 bytes
00101655 MOV RAX,qword ptr [RBP + -0x28]
00101659 LEA RCX,[RDX + RAX*0x1]
0010165d LEA RAX,[RBP + -0xc]
00101661 MOV RDX,RAX
00101664 LEA RAX,[0x102098]                             ; L"%02x"
0010166b MOV RSI,RAX
0010166e MOV RDI,RCX
00101671 MOV EAX,0x0
00101676 CALL 0x00101070                                ; __isoc99_swscanf
0010167b MOV ECX,dword ptr [RBP + -0xc]
0010167e MOV RDX,qword ptr [RBP + -0x18]
00101682 MOV RAX,qword ptr [RBP + -0x8]
00101686 ADD RAX,RDX
00101689 MOV EDX,ECX
0010168b MOV byte ptr [RAX],DL
0010168d ADD qword ptr [RBP + -0x8],0x1
00101692 MOV RAX,qword ptr [RBP + -0x8]
00101696 CMP RAX,qword ptr [RBP + -0x20]
0010169a JNC 0x001016e0
0010169c MOV RAX,qword ptr [RBP + -0x8]
001016a0 LEA RDX,[RAX*0x8]
001016a8 MOV RAX,qword ptr [RBP + -0x28]
001016ac ADD RAX,RDX
001016af MOV EAX,dword ptr [RAX]
001016b1 MOV EDI,EAX
001016b3 CALL 0x00101040                                ; iswxdigit(hex[2i])
001016b8 TEST EAX,EAX
001016ba JZ 0x001016e0
001016bc MOV RAX,qword ptr [RBP + -0x8]
001016c0 SHL RAX,0x3
001016c4 LEA RDX,[RAX + 0x4]
001016c8 MOV RAX,qword ptr [RBP + -0x28]
001016cc ADD RAX,RDX
001016cf MOV EAX,dword ptr [RAX]
001016d1 MOV EDI,EAX
001016d3 CALL 0x00101040                                ; iswxdigit(hex[2i+1])
001016d8 TEST EAX,EAX
001016da JNZ 0x00101649
001016e0 MOV RAX,qword ptr [RBP + -0x8]
001016e4 LEAVE
001016e5 RET

;===================================================================
; FUN_001016e6  globalReturnsTrue()  ->  return 1
;===================================================================
001016e6 PUSH RBP
001016e7 MOV RBP,RSP
001016ea MOV EAX,0x1
001016ef POP RBP
001016f0 RET

;===================================================================
; FUN_001016f1  globalReturnsFalse()  ->  return 0
;===================================================================
001016f1 PUSH RBP
001016f2 MOV RBP,RSP
001016f5 MOV EAX,0x0
001016fa POP RBP
001016fb RET

;===================================================================
; FUN_001016fc  globalReturnsTrueOrFalse()  ->  return rand() % 2
;===================================================================
001016fc PUSH RBP
001016fd MOV RBP,RSP
00101700 CALL 0x001010b0                                ; rand
00101705 MOV EDX,EAX
00101707 MOV EAX,EDX
00101709 SAR EAX,0x1f
0010170c SHR EAX,0x1f
0010170f ADD EDX,EAX
00101711 AND EDX,0x1
00101714 SUB EDX,EAX
00101716 MOV EAX,EDX
00101718 POP RBP
00101719 RET

;===================================================================
; Empty no-op functions (18x), identical body: PUSH RBP; NOP; POP RBP; RET
; Addresses: 0010171a 00101721 00101728 0010172f 00101736 0010173d 00101744
;            0010174b 00101752 00101759 00101760 00101767 0010176e 00101775
;            0010177c 00101783 0010178a 00101791
; Representative (FUN_0010171a):
;   0010171a PUSH RBP
;   0010171b MOV RBP,RSP
;   0010171e NOP
;   0010171f POP RBP
;   00101720 RET
; No observable behavior, no identifiable source mapping, not referenced by main.
;===================================================================

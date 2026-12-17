; Raw disassembly evidence record.
; Source: Ghidra MCP disassemble_function (non-decompiler view) ONLY.
; No decompiler / pseudocode tool was invoked. This file is evidence of what
; was read from the binary, not a translation step. Instructions are copied
; exactly as returned by Ghidra (Ghidra version 7.0.0, x86:LE:64 PIE, base 0x00100000).
;
; Binary: CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02
;
; ============================================================================
; RUNTIME / COMPILER BOILERPLATE (inspected for classification; NOT app-defined,
; NOT translated): _DT_INIT, FUN_00101020 (.plt.got stub), entry, _FINI_0,
; _INIT_0, _DT_FINI, deregister_tm_clones, register_tm_clones, PLT thunks.
; ============================================================================

entry  @ 001010f0  (CRT _start; passes main=0x1012b6 to __libc_start_main)
001010f0 XOR EBP,EBP
001010f2 MOV R9,RDX
001010f5 POP RSI
001010f6 MOV RDX,RSP
001010f9 AND RSP,-0x10
001010fd PUSH RAX
001010fe PUSH RSP
001010ff XOR R8D,R8D
00101102 XOR ECX,ECX
00101104 LEA RDI,[0x1012b6]
0010110b CALL qword ptr [0x00103fc0]
00101111 HLT

FUN_00101020 @ 00101020  (.plt.got / _init thunk - runtime)
00101020 PUSH qword ptr [0x00103ff0]
00101026 JMP qword ptr [0x00103ff8]

FUN_00101120 @ 00101120  (deregister_tm_clones - runtime)
00101120 LEA RDI,[0x104070]
00101127 LEA RAX,[0x104070]
0010112e CMP RAX,RDI
00101131 JZ 0x00101148
00101133 MOV RAX,qword ptr [0x00103fc8]
0010113a TEST RAX,RAX
0010113d JZ 0x00101148
0010113f JMP RAX
00101148 RET

FUN_00101150 @ 00101150  (register_tm_clones - runtime)
00101150 LEA RDI,[0x104070]
00101157 LEA RSI,[0x104070]
0010115e SUB RSI,RDI
00101161 MOV RAX,RSI
00101164 SHR RSI,0x3f
00101168 SAR RAX,0x3
0010116c ADD RSI,RAX
0010116f SAR RSI,0x1
00101172 JZ 0x00101188
00101174 MOV RAX,qword ptr [0x00103fd8]
0010117b TEST RAX,RAX
0010117e JZ 0x00101188
00101180 JMP RAX
00101188 RET

; ============================================================================
; APPLICATION-DEFINED FUNCTIONS (Juliet testcase + io.c support)
; ============================================================================

FUN_001011d9 @ 001011d9  == bad()
001011d9 PUSH RBP
001011da MOV RBP,RSP
001011dd SUB RSP,0x340
001011e4 MOV EAX,0x10
001011e9 SUB RAX,0x1
001011ed ADD RAX,0x198            ; alloca #1 size = 0x198 = 408 bytes (dataBadBuffer)
001011f3 MOV ESI,0x10
001011f8 MOV EDX,0x0
001011fd DIV RSI                   ; 16-byte alignment rounding
00101200 IMUL RAX,RAX,0x10
00101204 SUB RSP,RAX
00101207 MOV RAX,RSP
0010120a ADD RAX,0xf
0010120e SHR RAX,0x4
00101212 SHL RAX,0x4
00101216 MOV qword ptr [RBP + -0x10],RAX   ; dataBadBuffer ptr
0010121a MOV EAX,0x10
0010121f SUB RAX,0x1
00101223 ADD RAX,0x328            ; alloca #2 size = 0x328 = 808 bytes (dataGoodBuffer)
00101229 MOV ECX,0x10
0010122e MOV EDX,0x0
00101233 DIV RCX
00101236 IMUL RAX,RAX,0x10
0010123a SUB RSP,RAX
0010123d MOV RAX,RSP
00101240 ADD RAX,0xf
00101244 SHR RAX,0x4
00101248 SHL RAX,0x4
0010124c MOV qword ptr [RBP + -0x18],RAX   ; dataGoodBuffer ptr (never used)
00101250 MOV RAX,qword ptr [RBP + -0x10]
00101254 MOV qword ptr [RBP + -0x20],RAX   ; data = dataBadBuffer  (if(1))
00101258 MOV qword ptr [RBP + -0x8],0x0    ; i = 0
00101260 JMP 0x00101285
00101262 MOV RAX,qword ptr [RBP + -0x8]
00101266 MOV dword ptr [RBP + RAX*0x8 + -0x340],0x0   ; source[i].intOne = 0
00101271 MOV RAX,qword ptr [RBP + -0x8]
00101275 MOV dword ptr [RBP + RAX*0x8 + -0x33c],0x0   ; source[i].intTwo = 0
00101280 ADD qword ptr [RBP + -0x8],0x1
00101285 CMP qword ptr [RBP + -0x8],0x63               ; i <= 99 (100 elements)
0010128a JBE 0x00101262
0010128c LEA RCX,[RBP + -0x340]                         ; &source[0]
00101293 MOV RAX,qword ptr [RBP + -0x20]                ; data
00101297 MOV EDX,0x320                                  ; n = 0x320 = 800 bytes = 100 structs
0010129c MOV RSI,RCX
0010129f MOV RDI,RAX
001012a2 CALL 0x001010b0                                ; memmove(data, source, 800)
001012a7 MOV RAX,qword ptr [RBP + -0x20]
001012ab MOV RDI,RAX
001012ae CALL 0x0010153d                                ; printStructLine(data)
001012b3 NOP
001012b4 LEAVE
001012b5 RET

FUN_001012b6 @ 001012b6  == main()
001012b6 PUSH RBP
001012b7 MOV RBP,RSP
001012ba SUB RSP,0x10
001012be MOV dword ptr [RBP + -0x4],EDI         ; argc
001012c1 MOV qword ptr [RBP + -0x10],RSI        ; argv
001012c5 MOV EDI,0x0
001012ca CALL 0x00101080                         ; time(NULL)
001012cf MOV EDI,EAX
001012d1 CALL 0x00101060                         ; srand(...)
001012d6 LEA RAX,[0x102004]                       ; "Calling bad()..."
001012dd MOV RDI,RAX
001012e0 CALL 0x00101305                         ; printLine(...)
001012e5 MOV EAX,0x0
001012ea CALL 0x001011d9                         ; bad()
001012ef LEA RAX,[0x102015]                       ; "Finished bad()"
001012f6 MOV RDI,RAX
001012f9 CALL 0x00101305                         ; printLine(...)
001012fe MOV EAX,0x0
00101303 LEAVE
00101304 RET

FUN_00101305 @ 00101305  == printLine(const char *)
00101305 PUSH RBP
00101306 MOV RBP,RSP
00101309 SUB RSP,0x10
0010130d MOV qword ptr [RBP + -0x8],RDI
00101311 CMP qword ptr [RBP + -0x8],0x0
00101316 JZ 0x00101324
00101318 MOV RAX,qword ptr [RBP + -0x8]
0010131c MOV RDI,RAX
0010131f CALL 0x00101030                         ; puts(line)
00101324 NOP
00101325 LEAVE
00101326 RET

FUN_00101327 @ 00101327  == printWLine(const wchar_t *)
00101327 PUSH RBP
00101328 MOV RBP,RSP
0010132b SUB RSP,0x10
0010132f MOV qword ptr [RBP + -0x8],RDI
00101333 CMP qword ptr [RBP + -0x8],0x0
00101338 JZ 0x00101355
0010133a MOV RAX,qword ptr [RBP + -0x8]
0010133e MOV RSI,RAX
00101341 LEA RAX,[0x102024]                       ; L"%ls\n"
00101348 MOV RDI,RAX
0010134b MOV EAX,0x0
00101350 CALL 0x00101090                         ; wprintf
00101355 NOP
00101356 LEAVE
00101357 RET

FUN_00101358 @ 00101358  == printIntLine(int)   printf("%d\n")
00101358 PUSH RBP
00101359 MOV RBP,RSP
0010135c SUB RSP,0x10
00101360 MOV dword ptr [RBP + -0x4],EDI
00101363 MOV EAX,dword ptr [RBP + -0x4]
00101366 MOV ESI,EAX
00101368 LEA RAX,[0x102038]                       ; "%d\n"
0010136f MOV RDI,RAX
00101372 MOV EAX,0x0
00101377 CALL 0x00101050
0010137c NOP
0010137d LEAVE
0010137e RET

FUN_0010137f @ 0010137f  == printShortLine(short)  printf("%hd\n"), MOVSX
0010137f PUSH RBP
00101380 MOV RBP,RSP
00101383 SUB RSP,0x10
00101387 MOV EAX,EDI
00101389 MOV word ptr [RBP + -0x4],AX
0010138d MOVSX EAX,word ptr [RBP + -0x4]
00101391 MOV ESI,EAX
00101393 LEA RAX,[0x10203c]                       ; "%hd\n"
0010139a MOV RDI,RAX
0010139d MOV EAX,0x0
001013a2 CALL 0x00101050
001013a7 NOP
001013a8 LEAVE
001013a9 RET

FUN_001013aa @ 001013aa  == printFloatLine(float)  printf("%f\n"), CVTSS2SD
001013aa PUSH RBP
001013ab MOV RBP,RSP
001013ae SUB RSP,0x10
001013b2 MOVSS dword ptr [RBP + -0x4],XMM0
001013b7 PXOR XMM1,XMM1
001013bb CVTSS2SD XMM1,dword ptr [RBP + -0x4]
001013c0 MOVQ RAX,XMM1
001013c5 MOVQ XMM0,RAX
001013ca LEA RAX,[0x102041]                       ; "%f\n"
001013d1 MOV RDI,RAX
001013d4 MOV EAX,0x1
001013d9 CALL 0x00101050
001013de NOP
001013df LEAVE
001013e0 RET

FUN_001013e1 @ 001013e1  == printLongLine(long)  printf("%ld\n")
001013e1 PUSH RBP
001013e2 MOV RBP,RSP
001013e5 SUB RSP,0x10
001013e9 MOV qword ptr [RBP + -0x8],RDI
001013ed MOV RAX,qword ptr [RBP + -0x8]
001013f1 MOV RSI,RAX
001013f4 LEA RAX,[0x102045]                       ; "%ld\n"
001013fb MOV RDI,RAX
001013fe MOV EAX,0x0
00101403 CALL 0x00101050
00101408 NOP
00101409 LEAVE
0010140a RET

FUN_0010140b @ 0010140b  == printLongLongLine(long long)  printf("%ld\n")
0010140b PUSH RBP
0010140c MOV RBP,RSP
0010140f SUB RSP,0x10
00101413 MOV qword ptr [RBP + -0x8],RDI
00101417 MOV RAX,qword ptr [RBP + -0x8]
0010141b MOV RSI,RAX
0010141e LEA RAX,[0x102045]                       ; "%ld\n"
00101425 MOV RDI,RAX
00101428 MOV EAX,0x0
0010142d CALL 0x00101050
00101432 NOP
00101433 LEAVE
00101434 RET

FUN_00101435 @ 00101435  == printSizeTLine(size_t)  printf("%zu\n")
00101435 PUSH RBP
00101436 MOV RBP,RSP
00101439 SUB RSP,0x10
0010143d MOV qword ptr [RBP + -0x8],RDI
00101441 MOV RAX,qword ptr [RBP + -0x8]
00101445 MOV RSI,RAX
00101448 LEA RAX,[0x10204a]                       ; "%zu\n"
0010144f MOV RDI,RAX
00101452 MOV EAX,0x0
00101457 CALL 0x00101050
0010145c NOP
0010145d LEAVE
0010145e RET

FUN_0010145f @ 0010145f  == printHexCharLine(char, signed)  printf("%02x\n"), MOVSX
0010145f PUSH RBP
00101460 MOV RBP,RSP
00101463 SUB RSP,0x10
00101467 MOV EAX,EDI
00101469 MOV byte ptr [RBP + -0x4],AL
0010146c MOVSX EAX,byte ptr [RBP + -0x4]
00101470 MOV ESI,EAX
00101472 LEA RAX,[0x10204f]                       ; "%02x\n"
00101479 MOV RDI,RAX
0010147c MOV EAX,0x0
00101481 CALL 0x00101050
00101486 NOP
00101487 LEAVE
00101488 RET

FUN_00101489 @ 00101489  == printWcharLine(wchar_t)  builds {wc,0}; printf("%ls\n")
00101489 PUSH RBP
0010148a MOV RBP,RSP
0010148d SUB RSP,0x20
00101491 MOV dword ptr [RBP + -0x14],EDI
00101494 MOV EAX,dword ptr [RBP + -0x14]
00101497 MOV dword ptr [RBP + -0x8],EAX           ; wc[0] = c
0010149a MOV dword ptr [RBP + -0x4],0x0           ; wc[1] = 0
001014a1 LEA RAX,[RBP + -0x8]
001014a5 MOV RSI,RAX
001014a8 LEA RAX,[0x102055]                       ; "%ls\n" (narrow)
001014af MOV RDI,RAX
001014b2 MOV EAX,0x0
001014b7 CALL 0x00101050
001014bc NOP
001014bd LEAVE
001014be RET

FUN_001014bf @ 001014bf  == printUnsignedLine(unsigned)  printf("%u\n")
001014bf PUSH RBP
001014c0 MOV RBP,RSP
001014c3 SUB RSP,0x10
001014c7 MOV dword ptr [RBP + -0x4],EDI
001014ca MOV EAX,dword ptr [RBP + -0x4]
001014cd MOV ESI,EAX
001014cf LEA RAX,[0x10205a]                       ; "%u\n"
001014d6 MOV RDI,RAX
001014d9 MOV EAX,0x0
001014de CALL 0x00101050
001014e3 NOP
001014e4 LEAVE
001014e5 RET

FUN_001014e6 @ 001014e6  == printHexCharLine(unsigned char)  printf("%02x\n"), MOVZX
001014e6 PUSH RBP
001014e7 MOV RBP,RSP
001014ea SUB RSP,0x10
001014ee MOV EAX,EDI
001014f0 MOV byte ptr [RBP + -0x4],AL
001014f3 MOVZX EAX,byte ptr [RBP + -0x4]
001014f7 MOV ESI,EAX
001014f9 LEA RAX,[0x10204f]                       ; "%02x\n"
00101500 MOV RDI,RAX
00101503 MOV EAX,0x0
00101508 CALL 0x00101050
0010150d NOP
0010150e LEAVE
0010150f RET

FUN_00101510 @ 00101510  == printDoubleLine(double)  printf("%g\n")
00101510 PUSH RBP
00101511 MOV RBP,RSP
00101514 SUB RSP,0x10
00101518 MOVSD qword ptr [RBP + -0x8],XMM0
0010151d MOV RAX,qword ptr [RBP + -0x8]
00101521 MOVQ XMM0,RAX
00101526 LEA RAX,[0x10205e]                       ; "%g\n"
0010152d MOV RDI,RAX
00101530 MOV EAX,0x1
00101535 CALL 0x00101050
0010153a NOP
0010153b LEAVE
0010153c RET

FUN_0010153d @ 0010153d  == printStructLine(twoIntsStruct *)  printf("%d -- %d\n")
0010153d PUSH RBP
0010153e MOV RBP,RSP
00101541 SUB RSP,0x10
00101545 MOV qword ptr [RBP + -0x8],RDI
00101549 MOV RAX,qword ptr [RBP + -0x8]
0010154d MOV EDX,dword ptr [RAX + 0x4]            ; intTwo (offset +4)
00101550 MOV RAX,qword ptr [RBP + -0x8]
00101554 MOV EAX,dword ptr [RAX]                  ; intOne (offset +0)
00101556 MOV ESI,EAX
00101558 LEA RAX,[0x102062]                       ; "%d -- %d\n"
0010155f MOV RDI,RAX
00101562 MOV EAX,0x0
00101567 CALL 0x00101050
0010156c NOP
0010156d LEAVE
0010156e RET

FUN_0010156f @ 0010156f  == printHexBytesLine(const uint8_t *buf, size_t len)
0010156f PUSH RBP
00101570 MOV RBP,RSP
00101573 SUB RSP,0x20
00101577 MOV qword ptr [RBP + -0x18],RDI          ; buf
0010157b MOV qword ptr [RBP + -0x20],RSI          ; len
0010157f MOV qword ptr [RBP + -0x8],0x0           ; i = 0
00101587 JMP 0x001015b5
00101589 MOV RDX,qword ptr [RBP + -0x18]
0010158d MOV RAX,qword ptr [RBP + -0x8]
00101591 ADD RAX,RDX
00101594 MOVZX EAX,byte ptr [RAX]
00101597 MOVZX EAX,AL
0010159a MOV ESI,EAX
0010159c LEA RAX,[0x10206c]                       ; "%02x" (no newline)
001015a3 MOV RDI,RAX
001015a6 MOV EAX,0x0
001015ab CALL 0x00101050
001015b0 ADD qword ptr [RBP + -0x8],0x1
001015b5 MOV RAX,qword ptr [RBP + -0x8]
001015b9 CMP RAX,qword ptr [RBP + -0x20]
001015bd JC 0x00101589
001015bf LEA RAX,[0x102071]                       ; ""
001015c6 MOV RDI,RAX
001015c9 CALL 0x00101030                           ; puts("")
001015ce NOP
001015cf LEAVE
001015d0 RET

FUN_001015d1 @ 001015d1  == decodeHexChars(char *dst, size_t dstLen, const char *src)
001015d1 PUSH RBP
001015d2 MOV RBP,RSP
001015d5 SUB RSP,0x30
001015d9 MOV qword ptr [RBP + -0x18],RDI          ; dst
001015dd MOV qword ptr [RBP + -0x20],RSI          ; dstLen
001015e1 MOV qword ptr [RBP + -0x28],RDX          ; src
001015e5 MOV qword ptr [RBP + -0x8],0x0           ; i = 0
001015ed JMP 0x00101634
001015ef MOV RAX,qword ptr [RBP + -0x8]
001015f3 LEA RDX,[RAX + RAX*0x1]                   ; 2*i
001015f7 MOV RAX,qword ptr [RBP + -0x28]
001015fb LEA RCX,[RDX + RAX*0x1]                   ; &src[2*i]
001015ff LEA RAX,[RBP + -0xc]
00101603 MOV RDX,RAX
00101606 LEA RAX,[0x10206c]                       ; "%02x"
0010160d MOV RSI,RAX
00101610 MOV RDI,RCX
00101613 MOV EAX,0x0
00101618 CALL 0x001010a0                           ; sscanf(&src[2*i], "%02x", &tmp)
0010161d MOV ECX,dword ptr [RBP + -0xc]
00101620 MOV RDX,qword ptr [RBP + -0x18]
00101624 MOV RAX,qword ptr [RBP + -0x8]
00101628 ADD RAX,RDX
0010162b MOV EDX,ECX
0010162d MOV byte ptr [RAX],DL                     ; dst[i] = (char)tmp
0010162f ADD qword ptr [RBP + -0x8],0x1            ; i++
00101634 MOV RAX,qword ptr [RBP + -0x8]
00101638 CMP RAX,qword ptr [RBP + -0x20]
0010163c JNC 0x001016ab                            ; i >= dstLen -> done
0010163e CALL 0x001010d0                            ; __ctype_b_loc()
00101643 MOV RAX,qword ptr [RAX]
00101646 MOV RDX,qword ptr [RBP + -0x8]
0010164a LEA RCX,[RDX + RDX*0x1]
0010164e MOV RDX,qword ptr [RBP + -0x28]
00101652 ADD RDX,RCX
00101655 MOVZX EDX,byte ptr [RDX]                  ; src[2*i]
00101658 MOVSX RDX,DL
0010165c ADD RDX,RDX
0010165f ADD RAX,RDX
00101662 MOVZX EAX,word ptr [RAX]
00101665 MOVZX EAX,AX
00101668 AND EAX,0x1000                            ; _ISxdigit
0010166d TEST EAX,EAX
0010166f JZ 0x001016ab                            ; not hex digit -> done
00101671 CALL 0x001010d0
00101676 MOV RAX,qword ptr [RAX]
00101679 MOV RDX,qword ptr [RBP + -0x8]
0010167d ADD RDX,RDX
00101680 LEA RCX,[RDX + 0x1]
00101684 MOV RDX,qword ptr [RBP + -0x28]
00101688 ADD RDX,RCX
0010168b MOVZX EDX,byte ptr [RDX]                  ; src[2*i+1]
0010168e MOVSX RDX,DL
00101692 ADD RDX,RDX
00101695 ADD RAX,RDX
00101698 MOVZX EAX,word ptr [RAX]
0010169b MOVZX EAX,AX
0010169e AND EAX,0x1000
001016a3 TEST EAX,EAX
001016a5 JNZ 0x001015ef                            ; both hex digits -> continue
001016ab MOV RAX,qword ptr [RBP + -0x8]            ; return i
001016af LEAVE
001016b0 RET

FUN_001016b1 @ 001016b1  == decodeHexWChars(char *dst, size_t dstLen, const wchar_t *src)
001016b1 PUSH RBP
001016b2 MOV RBP,RSP
001016b5 SUB RSP,0x30
001016b9 MOV qword ptr [RBP + -0x18],RDI          ; dst
001016bd MOV qword ptr [RBP + -0x20],RSI          ; dstLen
001016c1 MOV qword ptr [RBP + -0x28],RDX          ; src (wchar_t*)
001016c5 MOV qword ptr [RBP + -0x8],0x0
001016cd JMP 0x00101718
001016cf MOV RAX,qword ptr [RBP + -0x8]
001016d3 LEA RDX,[RAX*0x8]                          ; 8*i (= 2*i wchar_t at 4 bytes)
001016db MOV RAX,qword ptr [RBP + -0x28]
001016df LEA RCX,[RDX + RAX*0x1]                    ; &src[2*i]
001016e3 LEA RAX,[RBP + -0xc]
001016e7 MOV RDX,RAX
001016ea LEA RAX,[0x102074]                         ; L"%02x"
001016f1 MOV RSI,RAX
001016f4 MOV RDI,RCX
001016f7 MOV EAX,0x0
001016fc CALL 0x00101070                             ; swscanf(&src[2*i], L"%02x", &tmp)
00101701 MOV ECX,dword ptr [RBP + -0xc]
00101704 MOV RDX,qword ptr [RBP + -0x18]
00101708 MOV RAX,qword ptr [RBP + -0x8]
0010170c ADD RAX,RDX
0010170f MOV EDX,ECX
00101711 MOV byte ptr [RAX],DL                       ; dst[i] = (char)tmp
00101713 ADD qword ptr [RBP + -0x8],0x1
00101718 MOV RAX,qword ptr [RBP + -0x8]
0010171c CMP RAX,qword ptr [RBP + -0x20]
00101720 JNC 0x00101766
00101722 MOV RAX,qword ptr [RBP + -0x8]
00101726 LEA RDX,[RAX*0x8]
0010172e MOV RAX,qword ptr [RBP + -0x28]
00101732 ADD RAX,RDX
00101735 MOV EAX,dword ptr [RAX]                     ; src[2*i]
00101737 MOV EDI,EAX
00101739 CALL 0x00101040                             ; iswxdigit(src[2*i])
0010173e TEST EAX,EAX
00101740 JZ 0x00101766
00101742 MOV RAX,qword ptr [RBP + -0x8]
00101746 SHL RAX,0x3
0010174a LEA RDX,[RAX + 0x4]
0010174e MOV RAX,qword ptr [RBP + -0x28]
00101752 ADD RAX,RDX
00101755 MOV EAX,dword ptr [RAX]                     ; src[2*i+1]
00101757 MOV EDI,EAX
00101759 CALL 0x00101040                             ; iswxdigit(src[2*i+1])
0010175e TEST EAX,EAX
00101760 JNZ 0x001016cf
00101766 MOV RAX,qword ptr [RBP + -0x8]              ; return i
0010176a LEAVE
0010176b RET

FUN_0010176c @ 0010176c  == globalReturnsTrue()  -> 1
0010176c PUSH RBP
0010176d MOV RBP,RSP
00101770 MOV EAX,0x1
00101775 POP RBP
00101776 RET

FUN_00101777 @ 00101777  == globalReturnsFalse()  -> 0
00101777 PUSH RBP
00101778 MOV RBP,RSP
0010177b MOV EAX,0x0
00101780 POP RBP
00101781 RET

FUN_00101782 @ 00101782  == globalReturnsTrueOrFalse()  -> rand() % 2
00101782 PUSH RBP
00101783 MOV RBP,RSP
00101786 CALL 0x001010c0                             ; rand()
0010178b MOV EDX,EAX
0010178d MOV EAX,EDX
0010178f SAR EAX,0x1f
00101792 SHR EAX,0x1f
00101795 ADD EDX,EAX
00101797 AND EDX,0x1
0010179a SUB EDX,EAX
0010179c MOV EAX,EDX
0010179e POP RBP
0010179f RET

; ----------------------------------------------------------------------------
; 18 empty functions:  push rbp; mov rbp,rsp; nop; pop rbp; ret  (void f(void){})
; Addresses (all identical bodies, confirmed individually via disassemble_function):
;   001017a0 001017a7 001017ae 001017b5 001017bc 001017c3 001017ca 001017d1
;   001017d8 001017df 001017e6 001017ed 001017f4 001017fb 00101802 00101809
;   00101810 00101817
; Representative listing:
; 001017a0 PUSH RBP / 001017a1 MOV RBP,RSP / 001017a4 NOP / 001017a5 POP RBP / 001017a6 RET
; ----------------------------------------------------------------------------

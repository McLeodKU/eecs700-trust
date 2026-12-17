; BugSpray Q2 / Case 2 — raw Ghidra disassembly evidence record
; Binary: CWE415_Double_Free__malloc_free_char_34  (ELF64, x86-64, LE, PIE, stripped)
; Source: GhidraMCP disassemble_function / read_memory (NO decompiler used)
; Only application-defined functions are listed (CRT/runtime/PLT thunks excluded).
; Each block is exactly as returned by disassemble_function.

;===========================================================================
; FUN_001011f9  ->  bad()   [malloc(100) ; free ; union-copy ; free (DOUBLE FREE)]
;===========================================================================
001011f9 PUSH RBP
001011fa MOV RBP,RSP
001011fd SUB RSP,0x20
00101201 MOV qword ptr [RBP + -0x8],0x0
00101209 MOV EDI,0x64                 ; malloc size = 100
0010120e CALL 0x001010a0              ; malloc
00101213 MOV qword ptr [RBP + -0x8],RAX
00101217 CMP qword ptr [RBP + -0x8],0x0
0010121c JNZ 0x00101228
0010121e MOV EDI,0xffffffff           ; exit(-1) on NULL
00101223 CALL 0x001010d0              ; exit
00101228 MOV RAX,qword ptr [RBP + -0x8]
0010122c MOV RDI,RAX
0010122f CALL 0x00101030              ; free(data)  <-- first free
00101234 MOV RAX,qword ptr [RBP + -0x8]
00101238 MOV qword ptr [RBP + -0x18],RAX   ; union: dataCopy = data
0010123c MOV RAX,qword ptr [RBP + -0x18]
00101240 MOV qword ptr [RBP + -0x10],RAX   ; union: data = dataCopy
00101244 MOV RAX,qword ptr [RBP + -0x10]
00101248 MOV RDI,RAX
0010124b CALL 0x00101030              ; free(data)  <-- SECOND free = double free
00101250 NOP
00101251 LEAVE
00101252 RET

;===========================================================================
; FUN_00101253  ->  main()
;===========================================================================
00101253 PUSH RBP
00101254 MOV RBP,RSP
00101257 SUB RSP,0x10
0010125b MOV dword ptr [RBP + -0x4],EDI       ; argc
0010125e MOV qword ptr [RBP + -0x10],RSI      ; argv
00101262 MOV EDI,0x0
00101267 CALL 0x00101090              ; time(0)
0010126c MOV EDI,EAX
0010126e CALL 0x00101070              ; srand(time(0))
00101273 LEA RAX,[0x102004]           ; "Calling bad()..."
0010127a MOV RDI,RAX
0010127d CALL 0x001012a2              ; printLine
00101282 MOV EAX,0x0
00101287 CALL 0x001011f9              ; bad()
0010128c LEA RAX,[0x102015]           ; "Finished bad()"
00101293 MOV RDI,RAX
00101296 CALL 0x001012a2              ; printLine
0010129b MOV EAX,0x0
001012a0 LEAVE
001012a1 RET

;===========================================================================
; FUN_001012a2  ->  printLine(char*)   { if(s) puts(s); }
;===========================================================================
001012a2 PUSH RBP
001012a3 MOV RBP,RSP
001012a6 SUB RSP,0x10
001012aa MOV qword ptr [RBP + -0x8],RDI
001012ae CMP qword ptr [RBP + -0x8],0x0
001012b3 JZ 0x001012c1
001012b5 MOV RAX,qword ptr [RBP + -0x8]
001012b9 MOV RDI,RAX
001012bc CALL 0x00101040              ; puts
001012c1 NOP
001012c2 LEAVE
001012c3 RET

;===========================================================================
; FUN_001012c4  ->  printWLine(wchar_t*)   wprintf(L"%ls\n", s)   fmt@0x102024
;===========================================================================
001012c4 PUSH RBP
001012c5 MOV RBP,RSP
001012c8 SUB RSP,0x10
001012cc MOV qword ptr [RBP + -0x8],RDI
001012d0 CMP qword ptr [RBP + -0x8],0x0
001012d5 JZ 0x001012f2
001012d7 MOV RAX,qword ptr [RBP + -0x8]
001012db MOV RSI,RAX
001012de LEA RAX,[0x102024]
001012e5 MOV RDI,RAX
001012e8 MOV EAX,0x0
001012ed CALL 0x001010b0              ; wprintf
001012f2 NOP
001012f3 LEAVE
001012f4 RET

;===========================================================================
; FUN_001012f5  ->  printIntLine(int)   printf("%d\n")   fmt@0x102038
;===========================================================================
001012f5 PUSH RBP
001012f6 MOV RBP,RSP
001012f9 SUB RSP,0x10
001012fd MOV dword ptr [RBP + -0x4],EDI
00101300 MOV EAX,dword ptr [RBP + -0x4]
00101303 MOV ESI,EAX
00101305 LEA RAX,[0x102038]
0010130c MOV RDI,RAX
0010130f MOV EAX,0x0
00101314 CALL 0x00101060              ; printf
00101319 NOP
0010131a LEAVE
0010131b RET

;===========================================================================
; FUN_0010131c  ->  printShortLine(short)   printf("%hd\n")   fmt@0x10203c
;===========================================================================
0010131c PUSH RBP
0010131d MOV RBP,RSP
00101320 SUB RSP,0x10
00101324 MOV EAX,EDI
00101326 MOV word ptr [RBP + -0x4],AX
0010132a MOVSX EAX,word ptr [RBP + -0x4]
0010132e MOV ESI,EAX
00101330 LEA RAX,[0x10203c]
00101337 MOV RDI,RAX
0010133a MOV EAX,0x0
0010133f CALL 0x00101060              ; printf
00101344 NOP
00101345 LEAVE
00101346 RET

;===========================================================================
; FUN_00101347  ->  printFloatLine(float)   printf("%f\n")   fmt@0x102041
;===========================================================================
00101347 PUSH RBP
00101348 MOV RBP,RSP
0010134b SUB RSP,0x10
0010134f MOVSS dword ptr [RBP + -0x4],XMM0
00101354 PXOR XMM1,XMM1
00101358 CVTSS2SD XMM1,dword ptr [RBP + -0x4]
0010135d MOVQ RAX,XMM1
00101362 MOVQ XMM0,RAX
00101367 LEA RAX,[0x102041]
0010136e MOV RDI,RAX
00101371 MOV EAX,0x1
00101376 CALL 0x00101060              ; printf
0010137b NOP
0010137c LEAVE
0010137d RET

;===========================================================================
; FUN_0010137e  ->  printLongLine(long)   printf("%ld\n")   fmt@0x102045
;===========================================================================
0010137e PUSH RBP
0010137f MOV RBP,RSP
00101382 SUB RSP,0x10
00101386 MOV qword ptr [RBP + -0x8],RDI
0010138a MOV RAX,qword ptr [RBP + -0x8]
0010138e MOV RSI,RAX
00101391 LEA RAX,[0x102045]
00101398 MOV RDI,RAX
0010139b MOV EAX,0x0
001013a0 CALL 0x00101060              ; printf
001013a5 NOP
001013a6 LEAVE
001013a7 RET

;===========================================================================
; FUN_001013a8  ->  printLongLongLine(long long)   printf("%ld\n")   fmt@0x102045
;===========================================================================
001013a8 PUSH RBP
001013a9 MOV RBP,RSP
001013ac SUB RSP,0x10
001013b0 MOV qword ptr [RBP + -0x8],RDI
001013b4 MOV RAX,qword ptr [RBP + -0x8]
001013b8 MOV RSI,RAX
001013bb LEA RAX,[0x102045]
001013c2 MOV RDI,RAX
001013c5 MOV EAX,0x0
001013ca CALL 0x00101060              ; printf
001013cf NOP
001013d0 LEAVE
001013d1 RET

;===========================================================================
; FUN_001013d2  ->  printSizeTLine(size_t)   printf("%zu\n")   fmt@0x10204a
;===========================================================================
001013d2 PUSH RBP
001013d3 MOV RBP,RSP
001013d6 SUB RSP,0x10
001013da MOV qword ptr [RBP + -0x8],RDI
001013de MOV RAX,qword ptr [RBP + -0x8]
001013e2 MOV RSI,RAX
001013e5 LEA RAX,[0x10204a]
001013ec MOV RDI,RAX
001013ef MOV EAX,0x0
001013f4 CALL 0x00101060              ; printf
001013f9 NOP
001013fa LEAVE
001013fb RET

;===========================================================================
; FUN_001013fc  ->  printHexCharLine(char, signed)   printf("%02x\n")  fmt@0x10204f
;===========================================================================
001013fc PUSH RBP
001013fd MOV RBP,RSP
00101400 SUB RSP,0x10
00101404 MOV EAX,EDI
00101406 MOV byte ptr [RBP + -0x4],AL
00101409 MOVSX EAX,byte ptr [RBP + -0x4]        ; sign-extend char -> int
0010140d MOV ESI,EAX
0010140f LEA RAX,[0x10204f]
00101416 MOV RDI,RAX
00101419 MOV EAX,0x0
0010141e CALL 0x00101060              ; printf
00101423 NOP
00101424 LEAVE
00101425 RET

;===========================================================================
; FUN_00101426  ->  printWcharLine(wchar_t)   printf("%ls\n", {wc,0})  fmt@0x102055
;===========================================================================
00101426 PUSH RBP
00101427 MOV RBP,RSP
0010142a SUB RSP,0x20
0010142e MOV dword ptr [RBP + -0x14],EDI
00101431 MOV EAX,dword ptr [RBP + -0x14]
00101434 MOV dword ptr [RBP + -0x8],EAX        ; wchar array [0] = wc
00101437 MOV dword ptr [RBP + -0x4],0x0        ; wchar array [1] = 0
0010143e LEA RAX,[RBP + -0x8]
00101442 MOV RSI,RAX
00101445 LEA RAX,[0x102055]
0010144c MOV RDI,RAX
0010144f MOV EAX,0x0
00101454 CALL 0x00101060              ; printf
00101459 NOP
0010145a LEAVE
0010145b RET

;===========================================================================
; FUN_0010145c  ->  printUnsignedLine(unsigned)   printf("%u\n")   fmt@0x10205a
;===========================================================================
0010145c PUSH RBP
0010145d MOV RBP,RSP
00101460 SUB RSP,0x10
00101464 MOV dword ptr [RBP + -0x4],EDI
00101467 MOV EAX,dword ptr [RBP + -0x4]
0010146a MOV ESI,EAX
0010146c LEA RAX,[0x10205a]
00101473 MOV RDI,RAX
00101476 MOV EAX,0x0
0010147b CALL 0x00101060              ; printf
00101480 NOP
00101481 LEAVE
00101482 RET

;===========================================================================
; FUN_00101483  ->  printHexUnsignedCharLine(unsigned char)  printf("%02x\n") fmt@0x10204f
;===========================================================================
00101483 PUSH RBP
00101484 MOV RBP,RSP
00101487 SUB RSP,0x10
0010148b MOV EAX,EDI
0010148d MOV byte ptr [RBP + -0x4],AL
00101490 MOVZX EAX,byte ptr [RBP + -0x4]        ; zero-extend uchar -> int
00101494 MOV ESI,EAX
00101496 LEA RAX,[0x10204f]
0010149d MOV RDI,RAX
001014a0 MOV EAX,0x0
001014a5 CALL 0x00101060              ; printf
001014aa NOP
001014ab LEAVE
001014ac RET

;===========================================================================
; FUN_001014ad  ->  printDoubleLine(double)   printf("%g\n")   fmt@0x10205e
;===========================================================================
001014ad PUSH RBP
001014ae MOV RBP,RSP
001014b1 SUB RSP,0x10
001014b5 MOVSD qword ptr [RBP + -0x8],XMM0
001014ba MOV RAX,qword ptr [RBP + -0x8]
001014be MOVQ XMM0,RAX
001014c3 LEA RAX,[0x10205e]
001014ca MOV RDI,RAX
001014cd MOV EAX,0x1
001014d2 CALL 0x00101060              ; printf
001014d7 NOP
001014d8 LEAVE
001014d9 RET

;===========================================================================
; FUN_001014da  ->  printStructLine(twoIntsStruct*)  printf("%d -- %d\n", s->a, s->b) fmt@0x102062
;===========================================================================
001014da PUSH RBP
001014db MOV RBP,RSP
001014de SUB RSP,0x10
001014e2 MOV qword ptr [RBP + -0x8],RDI
001014e6 MOV RAX,qword ptr [RBP + -0x8]
001014ea MOV EDX,dword ptr [RAX + 0x4]          ; s->second (3rd printf arg)
001014ed MOV RAX,qword ptr [RBP + -0x8]
001014f1 MOV EAX,dword ptr [RAX]                ; s->first (2nd printf arg)
001014f3 MOV ESI,EAX
001014f5 LEA RAX,[0x102062]
001014fc MOV RDI,RAX
001014ff MOV EAX,0x0
00101504 CALL 0x00101060              ; printf
00101509 NOP
0010150a LEAVE
0010150b RET

;===========================================================================
; FUN_0010150c  ->  printBytesLine/printHexBytes(void* data, size_t len)
;                    for i in 0..len: printf("%02x", data[i]) ; puts("")  fmt@0x10206c ""@0x102071
;===========================================================================
0010150c PUSH RBP
0010150d MOV RBP,RSP
00101510 SUB RSP,0x20
00101514 MOV qword ptr [RBP + -0x18],RDI        ; data
00101518 MOV qword ptr [RBP + -0x20],RSI        ; len
0010151c MOV qword ptr [RBP + -0x8],0x0         ; i = 0
00101524 JMP 0x00101552
00101526 MOV RDX,qword ptr [RBP + -0x18]
0010152a MOV RAX,qword ptr [RBP + -0x8]
0010152e ADD RAX,RDX
00101531 MOVZX EAX,byte ptr [RAX]               ; data[i]
00101534 MOVZX EAX,AL
00101537 MOV ESI,EAX
00101539 LEA RAX,[0x10206c]                      ; "%02x"
00101540 MOV RDI,RAX
00101543 MOV EAX,0x0
00101548 CALL 0x00101060              ; printf
0010154d ADD qword ptr [RBP + -0x8],0x1          ; i++
00101552 MOV RAX,qword ptr [RBP + -0x8]
00101556 CMP RAX,qword ptr [RBP + -0x20]
0010155a JC 0x00101526
0010155c LEA RAX,[0x102071]                      ; ""
00101563 MOV RDI,RAX
00101566 CALL 0x00101040              ; puts("")
0010156b NOP
0010156c LEAVE
0010156d RET

;===========================================================================
; FUN_0010156e  ->  decodeHexChars(char* dst, size_t dstLen, char* src)
;                    sscanf(&src[2i],"%02x",&tmp); dst[i]=tmp; while xdigit pairs; returns i
;                    fmt@0x10206c ("%02x"); ctype via __ctype_b_loc, mask 0x1000 (_ISxdigit)
;===========================================================================
0010156e PUSH RBP
0010156f MOV RBP,RSP
00101572 SUB RSP,0x30
00101576 MOV qword ptr [RBP + -0x18],RDI         ; dst
0010157a MOV qword ptr [RBP + -0x20],RSI         ; dstLen
0010157e MOV qword ptr [RBP + -0x28],RDX         ; src
00101582 MOV qword ptr [RBP + -0x8],0x0          ; i = 0
0010158a JMP 0x001015d1
0010158c MOV RAX,qword ptr [RBP + -0x8]
00101590 LEA RDX,[RAX + RAX*0x1]                  ; 2*i
00101594 MOV RAX,qword ptr [RBP + -0x28]
00101598 LEA RCX,[RDX + RAX*0x1]                  ; &src[2i]
0010159c LEA RAX,[RBP + -0xc]                      ; &tmp (int)
001015a0 MOV RDX,RAX
001015a3 LEA RAX,[0x10206c]                        ; "%02x"
001015aa MOV RSI,RAX
001015ad MOV RDI,RCX
001015b0 MOV EAX,0x0
001015b5 CALL 0x001010c0              ; __isoc99_sscanf
001015ba MOV ECX,dword ptr [RBP + -0xc]           ; tmp
001015bd MOV RDX,qword ptr [RBP + -0x18]          ; dst
001015c1 MOV RAX,qword ptr [RBP + -0x8]           ; i
001015c5 ADD RAX,RDX
001015c8 MOV EDX,ECX
001015ca MOV byte ptr [RAX],DL                     ; dst[i] = (char)tmp
001015cc ADD qword ptr [RBP + -0x8],0x1            ; i++
001015d1 MOV RAX,qword ptr [RBP + -0x8]
001015d5 CMP RAX,qword ptr [RBP + -0x20]
001015d9 JNC 0x00101648                            ; while i < dstLen
001015db CALL 0x001010f0              ; __ctype_b_loc
001015e0 MOV RAX,qword ptr [RAX]
001015e3 MOV RDX,qword ptr [RBP + -0x8]
001015e7 LEA RCX,[RDX + RDX*0x1]                    ; 2*i
001015eb MOV RDX,qword ptr [RBP + -0x28]
001015ef ADD RDX,RCX
001015f2 MOVZX EDX,byte ptr [RDX]                   ; src[2i]
001015f5 MOVSX RDX,DL
001015f9 ADD RDX,RDX
001015fc ADD RAX,RDX
001015ff MOVZX EAX,word ptr [RAX]
00101602 MOVZX EAX,AX
00101605 AND EAX,0x1000                             ; _ISxdigit
0010160a TEST EAX,EAX
0010160c JZ 0x00101648
0010160e CALL 0x001010f0              ; __ctype_b_loc
00101613 MOV RAX,qword ptr [RAX]
00101616 MOV RDX,qword ptr [RBP + -0x8]
0010161a ADD RDX,RDX
0010161d LEA RCX,[RDX + 0x1]                         ; 2*i+1
00101621 MOV RDX,qword ptr [RBP + -0x28]
00101625 ADD RDX,RCX
00101628 MOVZX EDX,byte ptr [RDX]                    ; src[2i+1]
0010162b MOVSX RDX,DL
0010162f ADD RDX,RDX
00101632 ADD RAX,RDX
00101635 MOVZX EAX,word ptr [RAX]
00101638 MOVZX EAX,AX
0010163b AND EAX,0x1000
00101640 TEST EAX,EAX
00101642 JNZ 0x0010158c
00101648 MOV RAX,qword ptr [RBP + -0x8]             ; return i
0010164c LEAVE
0010164d RET

;===========================================================================
; FUN_0010164e  ->  decodeHexWChars(wchar_t* dst, size_t dstLen, wchar_t* src)
;                    swscanf(&src[2i],L"%02x",&tmp); iswxdigit checks; returns i
;                    fmt@0x102074 (L"%02x")
;===========================================================================
0010164e PUSH RBP
0010164f MOV RBP,RSP
00101652 SUB RSP,0x30
00101656 MOV qword ptr [RBP + -0x18],RDI          ; dst
0010165a MOV qword ptr [RBP + -0x20],RSI          ; dstLen
0010165e MOV qword ptr [RBP + -0x28],RDX          ; src
00101662 MOV qword ptr [RBP + -0x8],0x0           ; i = 0
0010166a JMP 0x001016b5
0010166c MOV RAX,qword ptr [RBP + -0x8]
00101670 LEA RDX,[RAX*0x8]                          ; 8*i (2 wchars)
00101678 MOV RAX,qword ptr [RBP + -0x28]
0010167c LEA RCX,[RDX + RAX*0x1]                     ; &src[2i]
00101680 LEA RAX,[RBP + -0xc]                         ; &tmp
00101684 MOV RDX,RAX
00101687 LEA RAX,[0x102074]                           ; L"%02x"
0010168e MOV RSI,RAX
00101691 MOV RDI,RCX
00101694 MOV EAX,0x0
00101699 CALL 0x00101080              ; __isoc99_swscanf
0010169e MOV ECX,dword ptr [RBP + -0xc]              ; tmp
001016a1 MOV RDX,qword ptr [RBP + -0x18]             ; dst
001016a5 MOV RAX,qword ptr [RBP + -0x8]              ; i (byte index, see note)
001016a9 ADD RAX,RDX
001016ac MOV EDX,ECX
001016ae MOV byte ptr [RAX],DL                        ; dst[i] = (char)tmp (byte store)
001016b0 ADD qword ptr [RBP + -0x8],0x1
001016b5 MOV RAX,qword ptr [RBP + -0x8]
001016b9 CMP RAX,qword ptr [RBP + -0x20]
001016bd JNC 0x00101703                               ; while i < dstLen
001016bf MOV RAX,qword ptr [RBP + -0x8]
001016c3 LEA RDX,[RAX*0x8]
001016cb MOV RAX,qword ptr [RBP + -0x28]
001016cf ADD RAX,RDX
001016d2 MOV EAX,dword ptr [RAX]                       ; src[2i] (wchar)
001016d4 MOV EDI,EAX
001016d6 CALL 0x00101050              ; iswxdigit
001016db TEST EAX,EAX
001016dd JZ 0x00101703
001016df MOV RAX,qword ptr [RBP + -0x8]
001016e3 SHL RAX,0x3
001016e7 LEA RDX,[RAX + 0x4]                           ; 8*i + 4
001016eb MOV RAX,qword ptr [RBP + -0x28]
001016ef ADD RAX,RDX
001016f2 MOV EAX,dword ptr [RAX]                        ; src[2i+1] (wchar)
001016f4 MOV EDI,EAX
001016f6 CALL 0x00101050              ; iswxdigit
001016fb TEST EAX,EAX
001016fd JNZ 0x0010166c
00101703 MOV RAX,qword ptr [RBP + -0x8]               ; return i
00101707 LEAVE
00101708 RET

;===========================================================================
; FUN_00101709  ->  globalReturnsTrue()   return 1
;===========================================================================
00101709 PUSH RBP
0010170a MOV RBP,RSP
0010170d MOV EAX,0x1
00101712 POP RBP
00101713 RET

;===========================================================================
; FUN_00101714  ->  globalReturnsFalse()   return 0
;===========================================================================
00101714 PUSH RBP
00101715 MOV RBP,RSP
00101718 MOV EAX,0x0
0010171d POP RBP
0010171e RET

;===========================================================================
; FUN_0010171f  ->  globalReturnsTrueOrFalse()   return rand() % 2  (abs modulo)
;===========================================================================
0010171f PUSH RBP
00101720 MOV RBP,RSP
00101723 CALL 0x001010e0              ; rand
00101728 MOV EDX,EAX
0010172a MOV EAX,EDX
0010172c SAR EAX,0x1f
0010172f SHR EAX,0x1f
00101732 ADD EDX,EAX
00101734 AND EDX,0x1
00101737 SUB EDX,EAX
00101739 MOV EAX,EDX
0010173b POP RBP
0010173c RET

;===========================================================================
; FUN_0010173d  ->  empty no-op function  (push rbp; mov rbp,rsp; nop; pop rbp; ret)
;===========================================================================
0010173d PUSH RBP
0010173e MOV RBP,RSP
00101741 NOP
00101742 POP RBP
00101743 RET

;===========================================================================
; FUN_00101744 .. FUN_001017b4  (17 functions)
; read_memory of 0x00101744 (119 bytes) returned the byte pattern
;   55 48 89 e5 90 5d c3  repeated 17 times = 17 identical empty functions:
;     PUSH RBP ; MOV RBP,RSP ; NOP ; POP RBP ; RET
; Addresses: 00101744 0010174b 00101752 00101759 00101760 00101767 0010176e
;            00101775 0010177c 00101783 0010178a 00101791 00101798 0010179f
;            001017a6 001017ad 001017b4
; (All disassemble identically to FUN_0010173d above.)
;===========================================================================

; --- end of application-defined functions ---
; Excluded as CRT/runtime/PLT: _DT_INIT(0x1000), FUN_00101020(plt stub),
; entry/_start(0x1110), FUN_00101140(deregister_tm_clones), FUN_00101170
; (register_tm_clones), _FINI_0(0x11b0), _INIT_0(0x11f0), _DT_FINI(0x17bc),
; and all PLT thunks (free,puts,printf,malloc,wprintf,exit,time,srand,rand,
; __isoc99_sscanf,__isoc99_swscanf,iswxdigit,__ctype_b_loc,__cxa_finalize).

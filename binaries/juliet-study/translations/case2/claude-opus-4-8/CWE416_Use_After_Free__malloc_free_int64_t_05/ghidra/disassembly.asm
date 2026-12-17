; Raw disassembly evidence for CWE416_Use_After_Free__malloc_free_int64_t_05
; Source: Ghidra MCP disassemble_function (NO decompiler used).
; Program: x86:LE:64 (gcc), base 0x00100000. Stripped (FUN_* names are Ghidra-assigned).
; Only application-defined functions are listed here (CRT/thunks omitted but noted).
; Identification comments (after ';') are analysis notes, not part of Ghidra output.

;=====================================================================
; FUN_001011f9  -> bad()   [called by main]
;=====================================================================
001011f9 PUSH RBP
001011fa MOV RBP,RSP
001011fd SUB RSP,0x10
00101201 MOV qword ptr [RBP + -0x8],0x0          ; data = NULL
00101209 MOV EAX,dword ptr [0x00104078]          ; global flag (==1)
0010120f TEST EAX,EAX
00101211 JZ 0x0010126e
00101213 MOV EDI,0x320                           ; 800 bytes = 100 * sizeof(int64_t)
00101218 CALL 0x001010a0                         ; malloc
0010121d MOV qword ptr [RBP + -0x8],RAX
00101221 CMP qword ptr [RBP + -0x8],0x0
00101226 JNZ 0x00101232
00101228 MOV EDI,0xffffffff                       ; -1
0010122d CALL 0x001010d0                         ; exit(-1)
00101232 MOV qword ptr [RBP + -0x10],0x0          ; i = 0
0010123a JMP 0x0010125b
0010123c MOV RAX,qword ptr [RBP + -0x10]
00101240 LEA RDX,[RAX*0x8]                        ; i * 8
00101248 MOV RAX,qword ptr [RBP + -0x8]
0010124c ADD RAX,RDX
0010124f MOV qword ptr [RAX],0x5                  ; data[i] = 5 (int64)
00101256 ADD qword ptr [RBP + -0x10],0x1
0010125b CMP qword ptr [RBP + -0x10],0x63         ; i <= 99
00101260 JBE 0x0010123c
00101262 MOV RAX,qword ptr [RBP + -0x8]
00101266 MOV RDI,RAX
00101269 CALL 0x00101030                          ; free(data)  <-- FREE
0010126e MOV EAX,dword ptr [0x00104078]           ; global flag again
00101274 TEST EAX,EAX
00101276 JZ 0x00101287
00101278 MOV RAX,qword ptr [RBP + -0x8]
0010127c MOV RAX,qword ptr [RAX]                  ; data[0]  <-- USE AFTER FREE
0010127f MOV RDI,RAX
00101282 CALL 0x001013df                          ; printLongLongLine(data[0])
00101287 NOP
00101288 LEAVE
00101289 RET

;=====================================================================
; FUN_0010128a  -> main
;=====================================================================
0010128a PUSH RBP
0010128b MOV RBP,RSP
0010128e SUB RSP,0x10
00101292 MOV dword ptr [RBP + -0x4],EDI           ; argc
00101295 MOV qword ptr [RBP + -0x10],RSI          ; argv
00101299 MOV EDI,0x0
0010129e CALL 0x00101090                          ; time(0)
001012a3 MOV EDI,EAX
001012a5 CALL 0x00101070                          ; srand(time(0))
001012aa LEA RAX,[0x102004]                        ; "Calling bad()..."
001012b1 MOV RDI,RAX
001012b4 CALL 0x001012d9                          ; printLine(...)
001012b9 MOV EAX,0x0
001012be CALL 0x001011f9                          ; bad()
001012c3 LEA RAX,[0x102015]                        ; "Finished bad()"
001012ca MOV RDI,RAX
001012cd CALL 0x001012d9                          ; printLine(...)
001012d2 MOV EAX,0x0                               ; return 0
001012d7 LEAVE
001012d8 RET

;=====================================================================
; FUN_001012d9  -> printLine(const char*)  { if(s) puts(s); }
;=====================================================================
001012d9 PUSH RBP
001012da MOV RBP,RSP
001012dd SUB RSP,0x10
001012e1 MOV qword ptr [RBP + -0x8],RDI
001012e5 CMP qword ptr [RBP + -0x8],0x0
001012ea JZ 0x001012f8
001012ec MOV RAX,qword ptr [RBP + -0x8]
001012f0 MOV RDI,RAX
001012f3 CALL 0x00101040                           ; puts
001012f8 NOP
001012f9 LEAVE
001012fa RET

;=====================================================================
; FUN_001012fb  -> printWLine(const wchar_t*) { if(s) wprintf(L"%ls\n", s); }  (fmt @0x102024)
;=====================================================================
001012fb PUSH RBP
001012fc MOV RBP,RSP
001012ff SUB RSP,0x10
00101303 MOV qword ptr [RBP + -0x8],RDI
00101307 CMP qword ptr [RBP + -0x8],0x0
0010130c JZ 0x00101329
0010130e MOV RAX,qword ptr [RBP + -0x8]
00101312 MOV RSI,RAX
00101315 LEA RAX,[0x102024]
0010131c MOV RDI,RAX
0010131f MOV EAX,0x0
00101324 CALL 0x001010b0                           ; wprintf
00101329 NOP
0010132a LEAVE
0010132b RET

;=====================================================================
; FUN_0010132c  -> printIntLine(int)   printf("%d\n", x)   (fmt @0x102038)
;=====================================================================
0010132c PUSH RBP
0010132d MOV RBP,RSP
00101330 SUB RSP,0x10
00101334 MOV dword ptr [RBP + -0x4],EDI
00101337 MOV EAX,dword ptr [RBP + -0x4]
0010133a MOV ESI,EAX
0010133c LEA RAX,[0x102038]
00101343 MOV RDI,RAX
00101346 MOV EAX,0x0
0010134b CALL 0x00101060                           ; printf
00101350 NOP
00101351 LEAVE
00101352 RET

;=====================================================================
; FUN_00101353  -> printShortLine(short)  printf("%hd\n", x)   (fmt @0x10203c)
;=====================================================================
00101353 PUSH RBP
00101354 MOV RBP,RSP
00101357 SUB RSP,0x10
0010135b MOV EAX,EDI
0010135d MOV word ptr [RBP + -0x4],AX
00101361 MOVSX EAX,word ptr [RBP + -0x4]
00101365 MOV ESI,EAX
00101367 LEA RAX,[0x10203c]
0010136e MOV RDI,RAX
00101371 MOV EAX,0x0
00101376 CALL 0x00101060                           ; printf
0010137b NOP
0010137c LEAVE
0010137d RET

;=====================================================================
; FUN_0010137e  -> printFloatLine(float)  printf("%f\n", (double)x)   (fmt @0x102041)
;=====================================================================
0010137e PUSH RBP
0010137f MOV RBP,RSP
00101382 SUB RSP,0x10
00101386 MOVSS dword ptr [RBP + -0x4],XMM0
0010138b PXOR XMM1,XMM1
0010138f CVTSS2SD XMM1,dword ptr [RBP + -0x4]
00101394 MOVQ RAX,XMM1
00101399 MOVQ XMM0,RAX
0010139e LEA RAX,[0x102041]
001013a5 MOV RDI,RAX
001013a8 MOV EAX,0x1
001013ad CALL 0x00101060                           ; printf
001013b2 NOP
001013b3 LEAVE
001013b4 RET

;=====================================================================
; FUN_001013b5  -> printLongLine(long)  printf("%ld\n", x)   (fmt @0x102045)
;=====================================================================
001013b5 PUSH RBP
001013b6 MOV RBP,RSP
001013b9 SUB RSP,0x10
001013bd MOV qword ptr [RBP + -0x8],RDI
001013c1 MOV RAX,qword ptr [RBP + -0x8]
001013c5 MOV RSI,RAX
001013c8 LEA RAX,[0x102045]
001013cf MOV RDI,RAX
001013d2 MOV EAX,0x0
001013d7 CALL 0x00101060                           ; printf
001013dc NOP
001013dd LEAVE
001013de RET

;=====================================================================
; FUN_001013df  -> printLongLongLine(int64)  printf("%ld\n", x)  (fmt @0x102045)  [called by bad]
;=====================================================================
001013df PUSH RBP
001013e0 MOV RBP,RSP
001013e3 SUB RSP,0x10
001013e7 MOV qword ptr [RBP + -0x8],RDI
001013eb MOV RAX,qword ptr [RBP + -0x8]
001013ef MOV RSI,RAX
001013f2 LEA RAX,[0x102045]
001013f9 MOV RDI,RAX
001013fc MOV EAX,0x0
00101401 CALL 0x00101060                           ; printf
00101406 NOP
00101407 LEAVE
00101408 RET

;=====================================================================
; FUN_00101409  -> printSizeLine/printLongLongUnsigned(size_t) printf("%zu\n", x) (fmt @0x10204a)
;=====================================================================
00101409 PUSH RBP
0010140a MOV RBP,RSP
0010140d SUB RSP,0x10
00101411 MOV qword ptr [RBP + -0x8],RDI
00101415 MOV RAX,qword ptr [RBP + -0x8]
00101419 MOV RSI,RAX
0010141c LEA RAX,[0x10204a]
00101423 MOV RDI,RAX
00101426 MOV EAX,0x0
0010142b CALL 0x00101060                           ; printf
00101430 NOP
00101431 LEAVE
00101432 RET

;=====================================================================
; FUN_00101433  -> printHexCharLine(signed char) printf("%02x\n", x) (fmt @0x10204f)
;=====================================================================
00101433 PUSH RBP
00101434 MOV RBP,RSP
00101437 SUB RSP,0x10
0010143b MOV EAX,EDI
0010143d MOV byte ptr [RBP + -0x4],AL
00101440 MOVSX EAX,byte ptr [RBP + -0x4]
00101444 MOV ESI,EAX
00101446 LEA RAX,[0x10204f]
0010144d MOV RDI,RAX
00101450 MOV EAX,0x0
00101455 CALL 0x00101060                           ; printf
0010145a NOP
0010145b LEAVE
0010145c RET

;=====================================================================
; FUN_0010145d  -> printWcharLine(wchar_t) builds {wc,0} and printf("%ls\n", arr) (fmt @0x102055)
;=====================================================================
0010145d PUSH RBP
0010145e MOV RBP,RSP
00101461 SUB RSP,0x20
00101465 MOV dword ptr [RBP + -0x14],EDI
00101468 MOV EAX,dword ptr [RBP + -0x14]
0010146b MOV dword ptr [RBP + -0x8],EAX           ; arr[0] = wc
0010146e MOV dword ptr [RBP + -0x4],0x0           ; arr[1] = L'\0'
00101475 LEA RAX,[RBP + -0x8]
00101479 MOV RSI,RAX
0010147c LEA RAX,[0x102055]
00101483 MOV RDI,RAX
00101486 MOV EAX,0x0
0010148b CALL 0x00101060                           ; printf
00101490 NOP
00101491 LEAVE
00101492 RET

;=====================================================================
; FUN_00101493  -> printUnsignedLine(unsigned) printf("%u\n", x) (fmt @0x10205a)
;=====================================================================
00101493 PUSH RBP
00101494 MOV RBP,RSP
00101497 SUB RSP,0x10
0010149b MOV dword ptr [RBP + -0x4],EDI
0010149e MOV EAX,dword ptr [RBP + -0x4]
001014a1 MOV ESI,EAX
001014a3 LEA RAX,[0x10205a]
001014aa MOV RDI,RAX
001014ad MOV EAX,0x0
001014b2 CALL 0x00101060                           ; printf
001014b7 NOP
001014b8 LEAVE
001014b9 RET

;=====================================================================
; FUN_001014ba  -> printHexCharLine(unsigned char) printf("%02x\n", x) (fmt @0x10204f)
;=====================================================================
001014ba PUSH RBP
001014bb MOV RBP,RSP
001014be SUB RSP,0x10
001014c2 MOV EAX,EDI
001014c4 MOV byte ptr [RBP + -0x4],AL
001014c7 MOVZX EAX,byte ptr [RBP + -0x4]
001014cb MOV ESI,EAX
001014cd LEA RAX,[0x10204f]
001014d4 MOV RDI,RAX
001014d7 MOV EAX,0x0
001014dc CALL 0x00101060                           ; printf
001014e1 NOP
001014e2 LEAVE
001014e3 RET

;=====================================================================
; FUN_001014e4  -> printDoubleLine(double) printf("%g\n", x) (fmt @0x10205e)
;=====================================================================
001014e4 PUSH RBP
001014e5 MOV RBP,RSP
001014e8 SUB RSP,0x10
001014ec MOVSD qword ptr [RBP + -0x8],XMM0
001014f1 MOV RAX,qword ptr [RBP + -0x8]
001014f5 MOVQ XMM0,RAX
001014fa LEA RAX,[0x10205e]
00101501 MOV RDI,RAX
00101504 MOV EAX,0x1
00101509 CALL 0x00101060                           ; printf
0010150e NOP
0010150f LEAVE
00101510 RET

;=====================================================================
; FUN_00101511  -> printStructLine(twoIntsStruct*) printf("%d -- %d\n", s->a, s->b) (fmt @0x102062)
;=====================================================================
00101511 PUSH RBP
00101512 MOV RBP,RSP
00101515 SUB RSP,0x10
00101519 MOV qword ptr [RBP + -0x8],RDI
0010151d MOV RAX,qword ptr [RBP + -0x8]
00101521 MOV EDX,dword ptr [RAX + 0x4]            ; s->intTwo
00101524 MOV RAX,qword ptr [RBP + -0x8]
00101528 MOV EAX,dword ptr [RAX]                  ; s->intOne
0010152a MOV ESI,EAX
0010152c LEA RAX,[0x102062]
00101533 MOV RDI,RAX
00101536 MOV EAX,0x0
0010153b CALL 0x00101060                           ; printf
00101540 NOP
00101541 LEAVE
00101542 RET

;=====================================================================
; FUN_00101543  -> printBytesLine(void* buf, size_t n): for i<n printf("%02x",buf[i]); puts("")
;                  (hex fmt @0x10206c "%02x", empty str @0x102071)
;=====================================================================
00101543 PUSH RBP
00101544 MOV RBP,RSP
00101547 SUB RSP,0x20
0010154b MOV qword ptr [RBP + -0x18],RDI          ; buf
0010154f MOV qword ptr [RBP + -0x20],RSI          ; n
00101553 MOV qword ptr [RBP + -0x8],0x0           ; i = 0
0010155b JMP 0x00101589
0010155d MOV RDX,qword ptr [RBP + -0x18]
00101561 MOV RAX,qword ptr [RBP + -0x8]
00101565 ADD RAX,RDX
00101568 MOVZX EAX,byte ptr [RAX]                 ; buf[i]
0010156b MOVZX EAX,AL
0010156e MOV ESI,EAX
00101570 LEA RAX,[0x10206c]                        ; "%02x"
00101577 MOV RDI,RAX
0010157a MOV EAX,0x0
0010157f CALL 0x00101060                           ; printf
00101584 ADD qword ptr [RBP + -0x8],0x1
00101589 MOV RAX,qword ptr [RBP + -0x8]
0010158d CMP RAX,qword ptr [RBP + -0x20]
00101591 JC 0x0010155d                             ; i < n
00101593 LEA RAX,[0x102071]                        ; ""
0010159a MOV RDI,RAX
0010159d CALL 0x00101040                           ; puts("")
001015a2 NOP
001015a3 LEAVE
001015a4 RET

;=====================================================================
; FUN_001015a5  -> decodeHexChars(char* dst, size_t dstLen, char* src)
;                  parses hex pairs from src into dst using isxdigit(__ctype_b_loc bit 0x1000)
;                  and sscanf("%02x",...) @0x10206c; returns count.
;=====================================================================
001015a5 PUSH RBP
001015a6 MOV RBP,RSP
001015a9 SUB RSP,0x30
001015ad MOV qword ptr [RBP + -0x18],RDI          ; dst
001015b1 MOV qword ptr [RBP + -0x20],RSI          ; dstLen
001015b5 MOV qword ptr [RBP + -0x28],RDX          ; src
001015b9 MOV qword ptr [RBP + -0x8],0x0           ; i = 0
001015c1 JMP 0x00101608
001015c3 MOV RAX,qword ptr [RBP + -0x8]
001015c7 LEA RDX,[RAX + RAX*0x1]                   ; i*2
001015cb MOV RAX,qword ptr [RBP + -0x28]
001015cf LEA RCX,[RDX + RAX*0x1]                   ; &src[i*2]
001015d3 LEA RAX,[RBP + -0xc]
001015d7 MOV RDX,RAX                               ; &tmp
001015da LEA RAX,[0x10206c]                        ; "%02x"
001015e1 MOV RSI,RAX
001015e4 MOV RDI,RCX
001015e7 MOV EAX,0x0
001015ec CALL 0x001010c0                           ; __isoc99_sscanf
001015f1 MOV ECX,dword ptr [RBP + -0xc]
001015f4 MOV RDX,qword ptr [RBP + -0x18]
001015f8 MOV RAX,qword ptr [RBP + -0x8]
001015fc ADD RAX,RDX
001015ff MOV EDX,ECX
00101601 MOV byte ptr [RAX],DL                     ; dst[i] = (char)tmp
00101603 ADD qword ptr [RBP + -0x8],0x1
00101608 MOV RAX,qword ptr [RBP + -0x8]
0010160c CMP RAX,qword ptr [RBP + -0x20]
00101610 JNC 0x0010167f                            ; i >= dstLen -> end
00101612 CALL 0x001010f0                           ; __ctype_b_loc
00101617 MOV RAX,qword ptr [RAX]
0010161a MOV RDX,qword ptr [RBP + -0x8]
0010161e LEA RCX,[RDX + RDX*0x1]                   ; i*2
00101622 MOV RDX,qword ptr [RBP + -0x28]
00101626 ADD RDX,RCX
00101629 MOVZX EDX,byte ptr [RDX]                  ; src[i*2]
0010162c MOVSX RDX,DL
00101630 ADD RDX,RDX
00101633 ADD RAX,RDX
00101636 MOVZX EAX,word ptr [RAX]
00101639 MOVZX EAX,AX
0010163c AND EAX,0x1000                            ; _ISxdigit
00101641 TEST EAX,EAX
00101643 JZ 0x0010167f
00101645 CALL 0x001010f0                           ; __ctype_b_loc
0010164a MOV RAX,qword ptr [RAX]
0010164d MOV RDX,qword ptr [RBP + -0x8]
00101651 ADD RDX,RDX
00101654 LEA RCX,[RDX + 0x1]                        ; i*2+1
00101658 MOV RDX,qword ptr [RBP + -0x28]
0010165c ADD RDX,RCX
0010165f MOVZX EDX,byte ptr [RDX]                  ; src[i*2+1]
00101662 MOVSX RDX,DL
00101666 ADD RDX,RDX
00101669 ADD RAX,RDX
0010166c MOVZX EAX,word ptr [RAX]
0010166f MOVZX EAX,AX
00101672 AND EAX,0x1000
00101677 TEST EAX,EAX
00101679 JNZ 0x001015c3                            ; both hex -> continue
0010167f MOV RAX,qword ptr [RBP + -0x8]            ; return i
00101683 LEAVE
00101684 RET

;=====================================================================
; FUN_00101685  -> decodeHexWChars(wchar_t* dst, size_t dstLen, wchar_t* src)
;                  same as decodeHexChars but wide: iswxdigit + swscanf(L"%02x") @0x102074
;=====================================================================
00101685 PUSH RBP
00101686 MOV RBP,RSP
00101689 SUB RSP,0x30
0010168d MOV qword ptr [RBP + -0x18],RDI          ; dst
00101691 MOV qword ptr [RBP + -0x20],RSI          ; dstLen
00101695 MOV qword ptr [RBP + -0x28],RDX          ; src
00101699 MOV qword ptr [RBP + -0x8],0x0           ; i = 0
001016a1 JMP 0x001016ec
001016a3 MOV RAX,qword ptr [RBP + -0x8]
001016a7 LEA RDX,[RAX*0x8]                         ; i*8 (wchar_t pair = 2*4 bytes)
001016af MOV RAX,qword ptr [RBP + -0x28]
001016b3 LEA RCX,[RDX + RAX*0x1]
001016b7 LEA RAX,[RBP + -0xc]
001016bb MOV RDX,RAX
001016be LEA RAX,[0x102074]                        ; L"%02x"
001016c5 MOV RSI,RAX
001016c8 MOV RDI,RCX
001016cb MOV EAX,0x0
001016d0 CALL 0x00101080                           ; __isoc99_swscanf
001016d5 MOV ECX,dword ptr [RBP + -0xc]
001016d8 MOV RDX,qword ptr [RBP + -0x18]
001016dc MOV RAX,qword ptr [RBP + -0x8]
001016e0 ADD RAX,RDX
001016e3 MOV EDX,ECX
001016e5 MOV byte ptr [RAX],DL                     ; NOTE: stores a single byte (dst[i] low byte)
001016e7 ADD qword ptr [RBP + -0x8],0x1
001016ec MOV RAX,qword ptr [RBP + -0x8]
001016f0 CMP RAX,qword ptr [RBP + -0x20]
001016f4 JNC 0x0010173a
001016f6 MOV RAX,qword ptr [RBP + -0x8]
001016fa LEA RDX,[RAX*0x8]
00101702 MOV RAX,qword ptr [RBP + -0x28]
00101706 ADD RAX,RDX
00101709 MOV EAX,dword ptr [RAX]                  ; src[i*2]
0010170b MOV EDI,EAX
0010170d CALL 0x00101050                           ; iswxdigit
00101712 TEST EAX,EAX
00101714 JZ 0x0010173a
00101716 MOV RAX,qword ptr [RBP + -0x8]
0010171a SHL RAX,0x3
0010171e LEA RDX,[RAX + 0x4]                        ; i*8 + 4
00101722 MOV RAX,qword ptr [RBP + -0x28]
00101726 ADD RAX,RDX
00101729 MOV EAX,dword ptr [RAX]                  ; src[i*2+1]
0010172b MOV EDI,EAX
0010172d CALL 0x00101050                           ; iswxdigit
00101732 TEST EAX,EAX
00101734 JNZ 0x001016a3
0010173a MOV RAX,qword ptr [RBP + -0x8]            ; return i
0010173e LEAVE
0010173f RET

;=====================================================================
; FUN_00101740  -> globalReturnsTrue()  { return 1; }
;=====================================================================
00101740 PUSH RBP
00101741 MOV RBP,RSP
00101744 MOV EAX,0x1
00101749 POP RBP
0010174a RET

;=====================================================================
; FUN_0010174b  -> globalReturnsFalse() { return 0; }
;=====================================================================
0010174b PUSH RBP
0010174c MOV RBP,RSP
0010174f MOV EAX,0x0
00101754 POP RBP
00101755 RET

;=====================================================================
; FUN_00101756  -> globalReturnsTrueOrFalse() { return rand() % 2; }
;=====================================================================
00101756 PUSH RBP
00101757 MOV RBP,RSP
0010175a CALL 0x001010e0                           ; rand
0010175f MOV EDX,EAX
00101761 MOV EAX,EDX
00101763 SAR EAX,0x1f
00101766 SHR EAX,0x1f
00101769 ADD EDX,EAX
0010176b AND EDX,0x1
0010176e SUB EDX,EAX
00101770 MOV EAX,EDX
00101772 POP RBP
00101773 RET

;=====================================================================
; FUN_00101774 .. FUN_001017eb  -> 18 empty void functions (identical body):
;   PUSH RBP ; MOV RBP,RSP ; NOP ; POP RBP ; RET
; Addresses: 00101774 0010177b 00101782 00101789 00101790 00101797
;            0010179e 001017a5 001017ac 001017b3 001017ba 001017c1
;            001017c8 001017cf 001017d6 001017dd 001017e4 001017eb
; (Verified identical at 0x1774, 0x177b, 0x17eb; uniform 7-byte stride.)
;=====================================================================
; (body repeated 18x)
; PUSH RBP ; MOV RBP,RSP ; NOP ; POP RBP ; RET

; --- CRT / runtime functions (NOT application-defined, not translated) ---
; _DT_INIT@00101000, entry/_start@00101110, deregister_tm_clones@00101140,
; register_tm_clones@00101170, __do_global_dtors_aux(_FINI_0)@001011b0,
; frame_dummy(_INIT_0)@001011f0, _DT_FINI@001017f4, plus PLT thunks.

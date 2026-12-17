; BugSpray Q2 Case 2 - raw Ghidra disassembly (evidence record)
; Test: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
; Source: GhidraMCP disassemble_function (NO decompiler used).
; Format: ELF x86:LE:64 (PIE, base 0x00100000), gcc (Debian 14.2.0-19) 14.2.0.
; Only application-defined functions are listed. Thunks/PLT/GOT stubs and
; CRT glue (_start/entry, _DT_INIT, _DT_FINI, _FINI_0, deregister/register_tm_clones,
; frame_dummy) are excluded except where noted.
; ---------------------------------------------------------------------------

=== entry (_start) @ 001010f0  [CRT, passes FUN_001012cf=main to __libc_start_main] ===
001010f0 XOR EBP,EBP
001010f2 MOV R9,RDX
001010f5 POP RSI
001010f6 MOV RDX,RSP
001010f9 AND RSP,-0x10
001010fd PUSH RAX
001010fe PUSH RSP
001010ff XOR R8D,R8D
00101102 XOR ECX,ECX
00101104 LEA RDI,[0x1012cf]        ; RDI = main
0010110b CALL qword ptr [0x00103fc0] ; __libc_start_main
00101111 HLT

=== FUN_001012cf  main @ 001012cf ===
001012cf PUSH RBP
001012d0 MOV RBP,RSP
001012d3 SUB RSP,0x10
001012d7 MOV dword ptr [RBP + -0x4],EDI      ; argc
001012da MOV qword ptr [RBP + -0x10],RSI     ; argv
001012de MOV EDI,0x0
001012e3 CALL 0x00101090                     ; time(0)
001012e8 MOV EDI,EAX
001012ea CALL 0x00101070                     ; srand(time(0))
001012ef LEA RAX,[0x102004]                  ; "Calling bad()..."
001012f6 MOV RDI,RAX
001012f9 CALL 0x0010131e                     ; printLine
001012fe MOV EAX,0x0
00101303 CALL 0x001011d9                     ; bad()
00101308 LEA RAX,[0x102015]                  ; "Finished bad()"
0010130f MOV RDI,RAX
00101312 CALL 0x0010131e                     ; printLine
00101317 MOV EAX,0x0
0010131c LEAVE
0010131d RET

=== FUN_001011d9  bad @ 001011d9 ===
001011d9 PUSH RBP
001011da MOV RBP,RSP
001011dd SUB RSP,0x40
; --- alloca #1 (dataBadBuffer): ((16-1)+0x12)/16*16 = 32 bytes physical, logical size 10 ---
001011e1 MOV EAX,0x10
001011e6 SUB RAX,0x1
001011ea ADD RAX,0x12
001011ee MOV ESI,0x10
001011f3 MOV EDX,0x0
001011f8 DIV RSI
001011fb IMUL RAX,RAX,0x10
001011ff SUB RSP,RAX
00101202 MOV RAX,RSP
00101205 ADD RAX,0xf
00101209 SHR RAX,0x4
0010120d SHL RAX,0x4
00101211 MOV qword ptr [RBP + -0x18],RAX      ; dataBadBuffer ptr
; --- alloca #2 (dataGoodBuffer): ((16-1)+0x13)/16*16 = 32 bytes physical, logical size 11 ---
00101215 MOV EAX,0x10
0010121a SUB RAX,0x1
0010121e ADD RAX,0x13
00101222 MOV ECX,0x10
00101227 MOV EDX,0x0
0010122c DIV RCX
0010122f IMUL RAX,RAX,0x10
00101233 SUB RSP,RAX
00101236 MOV RAX,RSP
00101239 ADD RAX,0xf
0010123d SHR RAX,0x4
00101241 SHL RAX,0x4
00101245 MOV qword ptr [RBP + -0x20],RAX      ; dataGoodBuffer ptr (unused by sink)
00101249 MOV EAX,dword ptr [0x00102090]       ; GLOBAL_CONST_FIVE (== 5)
0010124f CMP EAX,0x5
00101252 JNZ 0x00101263
00101254 MOV RAX,qword ptr [RBP + -0x18]      ; data = dataBadBuffer
00101258 MOV qword ptr [RBP + -0x8],RAX
0010125c MOV RAX,qword ptr [RBP + -0x8]
00101260 MOV byte ptr [RAX],0x0               ; data[0] = '\0'
00101263 MOV RAX,0x4141414141414141           ; source[0..7] = "AAAAAAAA"
0010126d MOV qword ptr [RBP + -0x33],RAX
00101271 MOV dword ptr [RBP + -0x2c],0x414141 ; source[7..10]="AAA", source[10]='\0'
00101278 LEA RAX,[RBP + -0x33]
0010127c MOV RDI,RAX
0010127f CALL 0x00101050                       ; strlen(source) -> 10
00101284 MOV qword ptr [RBP + -0x28],RAX       ; srclen
00101288 MOV qword ptr [RBP + -0x10],0x0       ; i = 0
00101290 JMP 0x001012b2
00101292 MOV RDX,qword ptr [RBP + -0x8]         ; data
00101296 MOV RAX,qword ptr [RBP + -0x10]        ; i
0010129a ADD RDX,RAX                            ; &data[i]
0010129d LEA RCX,[RBP + -0x33]                  ; source
001012a1 MOV RAX,qword ptr [RBP + -0x10]
001012a5 ADD RAX,RCX                            ; &source[i]
001012a8 MOVZX EAX,byte ptr [RAX]
001012ab MOV byte ptr [RDX],AL                  ; data[i] = source[i]
001012ad ADD qword ptr [RBP + -0x10],0x1        ; i++
001012b2 MOV RAX,qword ptr [RBP + -0x28]        ; srclen
001012b6 ADD RAX,0x1                            ; srclen + 1
001012ba CMP qword ptr [RBP + -0x10],RAX        ; i < srclen+1  (loop writes 11 bytes into 10-byte buf)
001012be JC 0x00101292
001012c0 MOV RAX,qword ptr [RBP + -0x8]
001012c4 MOV RDI,RAX
001012c7 CALL 0x0010131e                        ; printLine(data)
001012cc NOP
001012cd LEAVE
001012ce RET

=== FUN_0010131e  printLine(char*) @ 0010131e ===
0010131e PUSH RBP
0010131f MOV RBP,RSP
00101322 SUB RSP,0x10
00101326 MOV qword ptr [RBP + -0x8],RDI
0010132a CMP qword ptr [RBP + -0x8],0x0
0010132f JZ 0x0010133d
00101331 MOV RAX,qword ptr [RBP + -0x8]
00101335 MOV RDI,RAX
00101338 CALL 0x00101030                        ; puts
0010133d NOP
0010133e LEAVE
0010133f RET

=== FUN_00101340  printWLine(wchar_t*) @ 00101340 ; wprintf(L"%ls\n",s) ===
00101340 PUSH RBP ... CALL 0x001010a0 (wprintf, fmt @0x102024 L"%ls\n") ... RET

=== FUN_00101371  printIntLine(int) @ 00101371 ; printf("%d\n",x) fmt@0x102038 ===
=== FUN_00101398  printShortLine(short) @ 00101398 ; printf("%hd\n",x) fmt@0x10203c ===
=== FUN_001013c3  printFloatLine(float) @ 001013c3 ; printf("%f\n",(double)x) fmt@0x102041 ===
=== FUN_001013fa  printLongLine(long) @ 001013fa ; printf("%ld\n",x) fmt@0x102045 ===
=== FUN_00101424  printLongLongLine(long long) @ 00101424 ; printf("%ld\n",x) fmt@0x102045 ===
=== FUN_0010144e  printSize_tLine(size_t) @ 0010144e ; printf("%zu\n",x) fmt@0x10204a ===
=== FUN_00101478  printHexCharLine(signed char) @ 00101478 ; printf("%02x\n",(int)(signed char)) fmt@0x10204f ===
=== FUN_001014a2  printWcharLine(wchar_t) @ 001014a2 ; wchar_t s[2]={c,0}; printf("%ls\n",s) fmt@0x102055 ===
=== FUN_001014d8  printUnsignedLine(unsigned) @ 001014d8 ; printf("%u\n",x) fmt@0x10205a ===
=== FUN_001014ff  printHexUnsignedCharLine(unsigned char) @ 001014ff ; printf("%02x\n",x) fmt@0x10204f ===
=== FUN_00101529  printDoubleLine(double) @ 00101529 ; printf("%g\n",x) fmt@0x10205e ===
=== FUN_00101556  printStructLine(twoIntsStruct*) @ 00101556 ; printf("%d -- %d\n",s->a,s->b) fmt@0x102062 ===

; representative full listings for the two non-trivial loop helpers:

=== FUN_00101588  printBytesLine / printHexBytesLine(ptr,len) @ 00101588 ===
00101588 PUSH RBP
00101589 MOV RBP,RSP
0010158c SUB RSP,0x20
00101590 MOV qword ptr [RBP + -0x18],RDI
00101594 MOV qword ptr [RBP + -0x20],RSI
00101598 MOV qword ptr [RBP + -0x8],0x0
001015a0 JMP 0x001015ce
001015a2 MOV RDX,qword ptr [RBP + -0x18]
001015a6 MOV RAX,qword ptr [RBP + -0x8]
001015aa ADD RAX,RDX
001015ad MOVZX EAX,byte ptr [RAX]
001015b0 MOVZX EAX,AL
001015b3 MOV ESI,EAX
001015b5 LEA RAX,[0x10206c]                     ; "%02x"
001015bc MOV RDI,RAX
001015bf MOV EAX,0x0
001015c4 CALL 0x00101060                         ; printf
001015c9 ADD qword ptr [RBP + -0x8],0x1
001015ce MOV RAX,qword ptr [RBP + -0x8]
001015d2 CMP RAX,qword ptr [RBP + -0x20]
001015d6 JC 0x001015a2
001015d8 LEA RAX,[0x102071]                       ; "" (empty)
001015df MOV RDI,RAX
001015e2 CALL 0x00101030                          ; puts  -> newline
001015e7 NOP
001015e8 LEAVE
001015e9 RET

=== FUN_001015ea  decodeHexChars(char* dst,size_t len,char* src) @ 001015ea ===
001015ea PUSH RBP
001015eb MOV RBP,RSP
001015ee SUB RSP,0x30
001015f2 MOV qword ptr [RBP + -0x18],RDI          ; dst
001015f6 MOV qword ptr [RBP + -0x20],RSI          ; len
001015fa MOV qword ptr [RBP + -0x28],RDX          ; src
001015fe MOV qword ptr [RBP + -0x8],0x0           ; i=0
00101606 JMP 0x0010164d
00101608 MOV RAX,qword ptr [RBP + -0x8]
0010160c LEA RDX,[RAX + RAX*0x1]                   ; 2*i
00101610 MOV RAX,qword ptr [RBP + -0x28]
00101614 LEA RCX,[RDX + RAX*0x1]                   ; src+2*i
00101618 LEA RAX,[RBP + -0xc]
0010161c MOV RDX,RAX                               ; &tmp
0010161f LEA RAX,[0x10206c]                        ; "%02x"
00101626 MOV RSI,RAX
00101629 MOV RDI,RCX
0010162c MOV EAX,0x0
00101631 CALL 0x001010b0                           ; sscanf
00101636 MOV ECX,dword ptr [RBP + -0xc]
00101639 MOV RDX,qword ptr [RBP + -0x18]
0010163d MOV RAX,qword ptr [RBP + -0x8]
00101641 ADD RAX,RDX
00101644 MOV EDX,ECX
00101646 MOV byte ptr [RAX],DL                     ; dst[i]=(char)tmp
00101648 ADD qword ptr [RBP + -0x8],0x1            ; i++
0010164d MOV RAX,qword ptr [RBP + -0x8]
00101651 CMP RAX,qword ptr [RBP + -0x20]
00101655 JNC 0x001016c4                            ; i>=len -> end
00101657 CALL 0x001010d0                            ; __ctype_b_loc
0010165c MOV RAX,qword ptr [RAX]
0010165f MOV RDX,qword ptr [RBP + -0x8]
00101663 LEA RCX,[RDX + RDX*0x1]
00101667 MOV RDX,qword ptr [RBP + -0x28]
0010166b ADD RDX,RCX
0010166e MOVZX EDX,byte ptr [RDX]                   ; src[2i]
00101671 MOVSX RDX,DL
00101675 ADD RDX,RDX
00101678 ADD RAX,RDX
0010167b MOVZX EAX,word ptr [RAX]
0010167e MOVZX EAX,AX
00101681 AND EAX,0x1000                             ; _ISxdigit
00101686 TEST EAX,EAX
00101688 JZ 0x001016c4
0010168a CALL 0x001010d0                             ; __ctype_b_loc
0010168f MOV RAX,qword ptr [RAX]
00101692 MOV RDX,qword ptr [RBP + -0x8]
00101696 ADD RDX,RDX
00101699 LEA RCX,[RDX + 0x1]
0010169d MOV RDX,qword ptr [RBP + -0x28]
001016a1 ADD RDX,RCX
001016a4 MOVZX EDX,byte ptr [RDX]                    ; src[2i+1]
001016a7 MOVSX RDX,DL
001016ab ADD RDX,RDX
001016ae ADD RAX,RDX
001016b1 MOVZX EAX,word ptr [RAX]
001016b4 MOVZX EAX,AX
001016b7 AND EAX,0x1000
001016bc TEST EAX,EAX
001016be JNZ 0x00101608
001016c4 MOV RAX,qword ptr [RBP + -0x8]              ; return i
001016c8 LEAVE
001016c9 RET

=== FUN_001016ca  decodeHexWChars(char* dst,size_t len,wchar_t* src) @ 001016ca ===
; wide analogue of decodeHexChars: swscanf(0x101080, fmt@0x102074 L"%02x"),
; iswxdigit(0x101040) guards; 4-byte wchar stride. (full listing captured in session)

=== FUN_00101785  globalReturnsTrue() @ 00101785 ; return 1 ===
00101785 PUSH RBP
00101786 MOV RBP,RSP
00101789 MOV EAX,0x1
0010178e POP RBP
0010178f RET

=== FUN_00101790  globalReturnsFalse() @ 00101790 ; return 0 ===
00101790 PUSH RBP
00101791 MOV RBP,RSP
00101794 MOV EAX,0x0
00101799 POP RBP
0010179a RET

=== FUN_0010179b  globalReturnsTrueOrFalse() @ 0010179b ; return rand()%2 ===
0010179b PUSH RBP
0010179c MOV RBP,RSP
0010179f CALL 0x001010c0                             ; rand()
001017a4 MOV EDX,EAX
001017a6 MOV EAX,EDX
001017a8 SAR EAX,0x1f
001017ab SHR EAX,0x1f
001017ae ADD EDX,EAX
001017b0 AND EDX,0x1
001017b3 SUB EDX,EAX
001017b5 MOV EAX,EDX
001017b7 POP RBP
001017b8 RET

=== empty void() functions (identical prologue/NOP/epilogue, 7 bytes each) ===
; FUN_001017b9, FUN_001017c0, FUN_001017c7, FUN_001017ce, FUN_001017d5,
; FUN_001017dc, FUN_001017e3, FUN_001017ea, FUN_001017f1, FUN_001017f8,
; FUN_001017ff, FUN_00101806, FUN_0010180d, FUN_00101814, FUN_0010181b,
; FUN_00101822, FUN_00101829, FUN_00101830   (18 functions)
; each:
;   PUSH RBP ; MOV RBP,RSP ; NOP ; POP RBP ; RET

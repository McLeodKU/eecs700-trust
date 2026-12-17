; ============================================================================
; Raw disassembly evidence record
; Program : CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08
; Source  : Ghidra MCP disassemble_function (NO decompiler used)
; Arch    : x86:LE:64 (x86-64, little-endian), ELF PIE, image base 0x00100000
;
; Contents: all application-defined functions. CRT/compiler-generated helpers
; (_start, .plt thunk, (de)register_tm_clones, init/fini) are shown at the end
; for context only and are NOT translated.
; ============================================================================

; ---- entry / _start (CRT, context only) @ 0x00101120 ----
00101120  XOR     EBP,EBP
00101122  MOV     R9,RDX
00101125  POP     RSI
00101126  MOV     RDX,RSP
00101129  AND     RSP,-0x10
0010112d  PUSH    RAX
0010112e  PUSH    RSP
0010112f  XOR     R8D,R8D
00101132  XOR     ECX,ECX
00101134  LEA     RDI,[0x1012a1]          ; RDI = main
0010113b  CALL    qword ptr [0x00103fc0]  ; __libc_start_main
00101141  HLT

; ============================================================================
; APPLICATION-DEFINED FUNCTIONS
; ============================================================================

; ---- staticReturnsTrue @ 0x00101209  (returns 1) ----
00101209  PUSH    RBP
0010120a  MOV     RBP,RSP
0010120d  MOV     EAX,0x1
00101212  POP     RBP
00101213  RET

; ---- staticReturnsFalse @ 0x00101214  (returns 0) ----
00101214  PUSH    RBP
00101215  MOV     RBP,RSP
00101218  MOV     EAX,0x0
0010121d  POP     RBP
0010121e  RET

; ---- bad @ 0x0010121f ----
0010121f  PUSH    RBP
00101220  MOV     RBP,RSP
00101223  SUB     RSP,0x30
00101227  MOV     qword ptr [RBP + -0x8],0x0      ; data = NULL
0010122f  MOV     EAX,0x0
00101234  CALL    0x00101209                      ; staticReturnsTrue()
00101239  TEST    EAX,EAX
0010123b  JZ      0x0010125c
0010123d  MOV     EDI,0xa                          ; size = 10 bytes
00101242  CALL    0x001010a0                      ; malloc(10)
00101247  MOV     qword ptr [RBP + -0x8],RAX      ; data = malloc result
0010124b  CMP     qword ptr [RBP + -0x8],0x0
00101250  JNZ     0x0010125c
00101252  MOV     EDI,0xffffffff
00101257  CALL    0x001010e0                      ; exit(-1) if NULL
0010125c  PXOR    XMM0,XMM0
00101260  MOVAPS  xmmword ptr [RBP + -0x30],XMM0  ; zero source[0..16]
00101264  MOVAPS  xmmword ptr [RBP + -0x20],XMM0  ; zero source[16..32]
00101268  MOVQ    qword ptr [RBP + -0x10],XMM0    ; zero source[32..40] -> 40-byte buf
0010126d  LEA     RCX,[RBP + -0x30]               ; &source
00101271  MOV     RAX,qword ptr [RBP + -0x8]      ; data
00101275  MOV     EDX,0x28                         ; n = 40 bytes
0010127a  MOV     RSI,RCX                          ; src = &source
0010127d  MOV     RDI,RAX                          ; dest = data
00101280  CALL    0x001010d0                      ; memmove(data, source, 40)
00101285  MOV     RAX,qword ptr [RBP + -0x8]
00101289  MOV     EAX,dword ptr [RAX]              ; *(int*)data
0010128b  MOV     EDI,EAX
0010128d  CALL    0x00101343                      ; printIntLine(*(int*)data)
00101292  MOV     RAX,qword ptr [RBP + -0x8]
00101296  MOV     RDI,RAX
00101299  CALL    0x00101030                      ; free(data)
0010129e  NOP
0010129f  LEAVE
001012a0  RET

; ---- main @ 0x001012a1 ----
001012a1  PUSH    RBP
001012a2  MOV     RBP,RSP
001012a5  SUB     RSP,0x10
001012a9  MOV     dword ptr [RBP + -0x4],EDI      ; argc
001012ac  MOV     qword ptr [RBP + -0x10],RSI     ; argv
001012b0  MOV     EDI,0x0
001012b5  CALL    0x00101090                      ; time(NULL)
001012ba  MOV     EDI,EAX
001012bc  CALL    0x00101070                      ; srand(time(NULL))
001012c1  LEA     RAX,[0x102004]                  ; "Calling bad()..."
001012c8  MOV     RDI,RAX
001012cb  CALL    0x001012f0                      ; printLine(...)
001012d0  MOV     EAX,0x0
001012d5  CALL    0x0010121f                      ; bad()
001012da  LEA     RAX,[0x102015]                  ; "Finished bad()"
001012e1  MOV     RDI,RAX
001012e4  CALL    0x001012f0                      ; printLine(...)
001012e9  MOV     EAX,0x0                          ; return 0
001012ee  LEAVE
001012ef  RET

; ---- printLine @ 0x001012f0  (if arg!=NULL puts(arg)) ----
001012f0  PUSH    RBP
001012f1  MOV     RBP,RSP
001012f4  SUB     RSP,0x10
001012f8  MOV     qword ptr [RBP + -0x8],RDI
001012fc  CMP     qword ptr [RBP + -0x8],0x0
00101301  JZ      0x0010130f
00101303  MOV     RAX,qword ptr [RBP + -0x8]
00101307  MOV     RDI,RAX
0010130a  CALL    0x00101040                      ; puts(arg)
0010130f  NOP
00101310  LEAVE
00101311  RET

; ---- printWLine @ 0x00101312  (wprintf(L"%ls\n", arg)) ----
00101312  PUSH    RBP
00101313  MOV     RBP,RSP
00101316  SUB     RSP,0x10
0010131a  MOV     qword ptr [RBP + -0x8],RDI
0010131e  CMP     qword ptr [RBP + -0x8],0x0
00101323  JZ      0x00101340
00101325  MOV     RAX,qword ptr [RBP + -0x8]
00101329  MOV     RSI,RAX
0010132c  LEA     RAX,[0x102024]                  ; L"%ls\n"
00101333  MOV     RDI,RAX
00101336  MOV     EAX,0x0
0010133b  CALL    0x001010b0                      ; wprintf
00101340  NOP
00101341  LEAVE
00101342  RET

; ---- printIntLine @ 0x00101343  (printf("%d\n", arg)) ----
00101343  PUSH    RBP
00101344  MOV     RBP,RSP
00101347  SUB     RSP,0x10
0010134b  MOV     dword ptr [RBP + -0x4],EDI
0010134e  MOV     EAX,dword ptr [RBP + -0x4]
00101351  MOV     ESI,EAX
00101353  LEA     RAX,[0x102038]                  ; "%d\n"
0010135a  MOV     RDI,RAX
0010135d  MOV     EAX,0x0
00101362  CALL    0x00101060                      ; printf
00101367  NOP
00101368  LEAVE
00101369  RET

; ---- printShortLine @ 0x0010136a  (printf("%hd\n", arg)) ----
0010136a  PUSH    RBP
0010136b  MOV     RBP,RSP
0010136e  SUB     RSP,0x10
00101372  MOV     EAX,EDI
00101374  MOV     word ptr [RBP + -0x4],AX
00101378  MOVSX   EAX,word ptr [RBP + -0x4]
0010137c  MOV     ESI,EAX
0010137e  LEA     RAX,[0x10203c]                  ; "%hd\n"
00101385  MOV     RDI,RAX
00101388  MOV     EAX,0x0
0010138d  CALL    0x00101060                      ; printf
00101392  NOP
00101393  LEAVE
00101394  RET

; ---- printFloatLine @ 0x00101395  (printf("%f\n", (double)arg)) ----
00101395  PUSH    RBP
00101396  MOV     RBP,RSP
00101399  SUB     RSP,0x10
0010139d  MOVSS   dword ptr [RBP + -0x4],XMM0
001013a2  PXOR    XMM1,XMM1
001013a6  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
001013ab  MOVQ    RAX,XMM1
001013b0  MOVQ    XMM0,RAX
001013b5  LEA     RAX,[0x102041]                  ; "%f\n"
001013bc  MOV     RDI,RAX
001013bf  MOV     EAX,0x1
001013c4  CALL    0x00101060                      ; printf
001013c9  NOP
001013ca  LEAVE
001013cb  RET

; ---- printLongLine @ 0x001013cc  (printf("%ld\n", arg)) ----
001013cc  PUSH    RBP
001013cd  MOV     RBP,RSP
001013d0  SUB     RSP,0x10
001013d4  MOV     qword ptr [RBP + -0x8],RDI
001013d8  MOV     RAX,qword ptr [RBP + -0x8]
001013dc  MOV     RSI,RAX
001013df  LEA     RAX,[0x102045]                  ; "%ld\n"
001013e6  MOV     RDI,RAX
001013e9  MOV     EAX,0x0
001013ee  CALL    0x00101060                      ; printf
001013f3  NOP
001013f4  LEAVE
001013f5  RET

; ---- printLongLongLine @ 0x001013f6  (printf("%ld\n", arg)) ----
001013f6  PUSH    RBP
001013f7  MOV     RBP,RSP
001013fa  SUB     RSP,0x10
001013fe  MOV     qword ptr [RBP + -0x8],RDI
00101402  MOV     RAX,qword ptr [RBP + -0x8]
00101406  MOV     RSI,RAX
00101409  LEA     RAX,[0x102045]                  ; "%ld\n"
00101410  MOV     RDI,RAX
00101413  MOV     EAX,0x0
00101418  CALL    0x00101060                      ; printf
0010141d  NOP
0010141e  LEAVE
0010141f  RET

; ---- printSizeTLine @ 0x00101420  (printf("%zu\n", arg)) ----
00101420  PUSH    RBP
00101421  MOV     RBP,RSP
00101424  SUB     RSP,0x10
00101428  MOV     qword ptr [RBP + -0x8],RDI
0010142c  MOV     RAX,qword ptr [RBP + -0x8]
00101430  MOV     RSI,RAX
00101433  LEA     RAX,[0x10204a]                  ; "%zu\n"
0010143a  MOV     RDI,RAX
0010143d  MOV     EAX,0x0
00101442  CALL    0x00101060                      ; printf
00101447  NOP
00101448  LEAVE
00101449  RET

; ---- printHexCharLine @ 0x0010144a  (printf("%02x\n", (signed char)arg)) ----
0010144a  PUSH    RBP
0010144b  MOV     RBP,RSP
0010144e  SUB     RSP,0x10
00101452  MOV     EAX,EDI
00101454  MOV     byte ptr [RBP + -0x4],AL
00101457  MOVSX   EAX,byte ptr [RBP + -0x4]
0010145b  MOV     ESI,EAX
0010145d  LEA     RAX,[0x10204f]                  ; "%02x\n"
00101464  MOV     RDI,RAX
00101467  MOV     EAX,0x0
0010146c  CALL    0x00101060                      ; printf
00101471  NOP
00101472  LEAVE
00101473  RET

; ---- printWcharLine @ 0x00101474  (printf("%ls\n", &{wc,0})) ----
00101474  PUSH    RBP
00101475  MOV     RBP,RSP
00101478  SUB     RSP,0x20
0010147c  MOV     dword ptr [RBP + -0x14],EDI
0010147f  MOV     EAX,dword ptr [RBP + -0x14]
00101482  MOV     dword ptr [RBP + -0x8],EAX       ; wideString[0] = wc
00101485  MOV     dword ptr [RBP + -0x4],0x0       ; wideString[1] = 0
0010148c  LEA     RAX,[RBP + -0x8]
00101490  MOV     RSI,RAX
00101493  LEA     RAX,[0x102055]                  ; "%ls\n"
0010149a  MOV     RDI,RAX
0010149d  MOV     EAX,0x0
001014a2  CALL    0x00101060                      ; printf
001014a7  NOP
001014a8  LEAVE
001014a9  RET

; ---- printUnsignedLine @ 0x001014aa  (printf("%u\n", arg)) ----
001014aa  PUSH    RBP
001014ab  MOV     RBP,RSP
001014ae  SUB     RSP,0x10
001014b2  MOV     dword ptr [RBP + -0x4],EDI
001014b5  MOV     EAX,dword ptr [RBP + -0x4]
001014b8  MOV     ESI,EAX
001014ba  LEA     RAX,[0x10205a]                  ; "%u\n"
001014c1  MOV     RDI,RAX
001014c4  MOV     EAX,0x0
001014c9  CALL    0x00101060                      ; printf
001014ce  NOP
001014cf  LEAVE
001014d0  RET

; ---- printHexUnsignedCharLine @ 0x001014d1  (printf("%02x\n", (unsigned char)arg)) ----
001014d1  PUSH    RBP
001014d2  MOV     RBP,RSP
001014d5  SUB     RSP,0x10
001014d9  MOV     EAX,EDI
001014db  MOV     byte ptr [RBP + -0x4],AL
001014de  MOVZX   EAX,byte ptr [RBP + -0x4]
001014e2  MOV     ESI,EAX
001014e4  LEA     RAX,[0x10204f]                  ; "%02x\n"
001014eb  MOV     RDI,RAX
001014ee  MOV     EAX,0x0
001014f3  CALL    0x00101060                      ; printf
001014f8  NOP
001014f9  LEAVE
001014fa  RET

; ---- printDoubleLine @ 0x001014fb  (printf("%g\n", arg)) ----
001014fb  PUSH    RBP
001014fc  MOV     RBP,RSP
001014ff  SUB     RSP,0x10
00101503  MOVSD   qword ptr [RBP + -0x8],XMM0
00101508  MOV     RAX,qword ptr [RBP + -0x8]
0010150c  MOVQ    XMM0,RAX
00101511  LEA     RAX,[0x10205e]                  ; "%g\n"
00101518  MOV     RDI,RAX
0010151b  MOV     EAX,0x1
00101520  CALL    0x00101060                      ; printf
00101525  NOP
00101526  LEAVE
00101527  RET

; ---- printStructLine @ 0x00101528  (printf("%d -- %d\n", s->a, s->b)) ----
00101528  PUSH    RBP
00101529  MOV     RBP,RSP
0010152c  SUB     RSP,0x10
00101530  MOV     qword ptr [RBP + -0x8],RDI
00101534  MOV     RAX,qword ptr [RBP + -0x8]
00101538  MOV     EDX,dword ptr [RAX + 0x4]       ; second int field
0010153b  MOV     RAX,qword ptr [RBP + -0x8]
0010153f  MOV     EAX,dword ptr [RAX]              ; first int field
00101541  MOV     ESI,EAX
00101543  LEA     RAX,[0x102062]                  ; "%d -- %d\n"
0010154a  MOV     RDI,RAX
0010154d  MOV     EAX,0x0
00101552  CALL    0x00101060                      ; printf
00101557  NOP
00101558  LEAVE
00101559  RET

; ---- printBytesLine @ 0x0010155a  (for i in 0..len printf("%02x", bytes[i]); puts("")) ----
0010155a  PUSH    RBP
0010155b  MOV     RBP,RSP
0010155e  SUB     RSP,0x20
00101562  MOV     qword ptr [RBP + -0x18],RDI      ; bytes
00101566  MOV     qword ptr [RBP + -0x20],RSI      ; len
0010156a  MOV     qword ptr [RBP + -0x8],0x0       ; i = 0
00101572  JMP     0x001015a0
00101574  MOV     RDX,qword ptr [RBP + -0x18]
00101578  MOV     RAX,qword ptr [RBP + -0x8]
0010157c  ADD     RAX,RDX
0010157f  MOVZX   EAX,byte ptr [RAX]
00101582  MOVZX   EAX,AL
00101585  MOV     ESI,EAX
00101587  LEA     RAX,[0x10206c]                  ; "%02x"
0010158e  MOV     RDI,RAX
00101591  MOV     EAX,0x0
00101596  CALL    0x00101060                      ; printf
0010159b  ADD     qword ptr [RBP + -0x8],0x1
001015a0  MOV     RAX,qword ptr [RBP + -0x8]
001015a4  CMP     RAX,qword ptr [RBP + -0x20]
001015a8  JC      0x00101574
001015aa  LEA     RAX,[0x102071]                  ; ""
001015b1  MOV     RDI,RAX
001015b4  CALL    0x00101040                      ; puts("")
001015b9  NOP
001015ba  LEAVE
001015bb  RET

; ---- decodeHexChars @ 0x001015bc  (sscanf(src,"%02x",&tmp) per hex pair, uses isxdigit) ----
001015bc  PUSH    RBP
001015bd  MOV     RBP,RSP
001015c0  SUB     RSP,0x30
001015c4  MOV     qword ptr [RBP + -0x18],RDI      ; dest
001015c8  MOV     qword ptr [RBP + -0x20],RSI      ; dest_len
001015cc  MOV     qword ptr [RBP + -0x28],RDX      ; src
001015d0  MOV     qword ptr [RBP + -0x8],0x0       ; i = 0
001015d8  JMP     0x0010161f
001015da  MOV     RAX,qword ptr [RBP + -0x8]
001015de  LEA     RDX,[RAX + RAX*0x1]              ; i*2
001015e2  MOV     RAX,qword ptr [RBP + -0x28]
001015e6  LEA     RCX,[RDX + RAX*0x1]              ; &src[i*2]
001015ea  LEA     RAX,[RBP + -0xc]
001015ee  MOV     RDX,RAX
001015f1  LEA     RAX,[0x10206c]                  ; "%02x"
001015f8  MOV     RSI,RAX
001015fb  MOV     RDI,RCX
001015fe  MOV     EAX,0x0
00101603  CALL    0x001010c0                      ; __isoc99_sscanf
00101608  MOV     ECX,dword ptr [RBP + -0xc]
0010160b  MOV     RDX,qword ptr [RBP + -0x18]
0010160f  MOV     RAX,qword ptr [RBP + -0x8]
00101613  ADD     RAX,RDX
00101616  MOV     EDX,ECX
00101618  MOV     byte ptr [RAX],DL               ; dest[i] = (char)tmp
0010161a  ADD     qword ptr [RBP + -0x8],0x1
0010161f  MOV     RAX,qword ptr [RBP + -0x8]
00101623  CMP     RAX,qword ptr [RBP + -0x20]
00101627  JNC     0x00101696
00101629  CALL    0x00101100                      ; __ctype_b_loc
0010162e  MOV     RAX,qword ptr [RAX]
00101631  MOV     RDX,qword ptr [RBP + -0x8]
00101635  LEA     RCX,[RDX + RDX*0x1]
00101639  MOV     RDX,qword ptr [RBP + -0x28]
0010163d  ADD     RDX,RCX
00101640  MOVZX   EDX,byte ptr [RDX]
00101643  MOVSX   RDX,DL
00101647  ADD     RDX,RDX
0010164a  ADD     RAX,RDX
0010164d  MOVZX   EAX,word ptr [RAX]
00101650  MOVZX   EAX,AX
00101653  AND     EAX,0x1000                       ; _ISxdigit
00101658  TEST    EAX,EAX
0010165a  JZ      0x00101696
0010165c  CALL    0x00101100                      ; __ctype_b_loc
00101661  MOV     RAX,qword ptr [RAX]
00101664  MOV     RDX,qword ptr [RBP + -0x8]
00101668  ADD     RDX,RDX
0010166b  LEA     RCX,[RDX + 0x1]
0010166f  MOV     RDX,qword ptr [RBP + -0x28]
00101673  ADD     RDX,RCX
00101676  MOVZX   EDX,byte ptr [RDX]
00101679  MOVSX   RDX,DL
0010167d  ADD     RDX,RDX
00101680  ADD     RAX,RDX
00101683  MOVZX   EAX,word ptr [RAX]
00101686  MOVZX   EAX,AX
00101689  AND     EAX,0x1000
0010168e  TEST    EAX,EAX
00101690  JNZ     0x001015da
00101696  MOV     RAX,qword ptr [RBP + -0x8]       ; return i
0010169a  LEAVE
0010169b  RET

; ---- decodeHexWChars @ 0x0010169c  (wide analogue of decodeHexChars, stride 8, iswxdigit) ----
0010169c  PUSH    RBP
0010169d  MOV     RBP,RSP
001016a0  SUB     RSP,0x30
001016a4  MOV     qword ptr [RBP + -0x18],RDI      ; dest
001016a8  MOV     qword ptr [RBP + -0x20],RSI      ; dest_len
001016ac  MOV     qword ptr [RBP + -0x28],RDX      ; src (wchar_t*)
001016b0  MOV     qword ptr [RBP + -0x8],0x0       ; i = 0
001016b8  JMP     0x00101703
001016ba  MOV     RAX,qword ptr [RBP + -0x8]
001016be  LEA     RDX,[RAX*0x8]                    ; i*8 (2 wchars)
001016c6  MOV     RAX,qword ptr [RBP + -0x28]
001016ca  LEA     RCX,[RDX + RAX*0x1]
001016ce  LEA     RAX,[RBP + -0xc]
001016d2  MOV     RDX,RAX
001016d5  LEA     RAX,[0x102074]                  ; L"%02x"
001016dc  MOV     RSI,RAX
001016df  MOV     RDI,RCX
001016e2  MOV     EAX,0x0
001016e7  CALL    0x00101080                      ; __isoc99_swscanf
001016ec  MOV     ECX,dword ptr [RBP + -0xc]
001016ef  MOV     RDX,qword ptr [RBP + -0x18]
001016f3  MOV     RAX,qword ptr [RBP + -0x8]
001016f7  ADD     RAX,RDX
001016fa  MOV     EDX,ECX
001016fc  MOV     byte ptr [RAX],DL
001016fe  ADD     qword ptr [RBP + -0x8],0x1
00101703  MOV     RAX,qword ptr [RBP + -0x8]
00101707  CMP     RAX,qword ptr [RBP + -0x20]
0010170b  JNC     0x00101751
0010170d  MOV     RAX,qword ptr [RBP + -0x8]
00101711  LEA     RDX,[RAX*0x8]
00101719  MOV     RAX,qword ptr [RBP + -0x28]
0010171d  ADD     RAX,RDX
00101720  MOV     EAX,dword ptr [RAX]
00101722  MOV     EDI,EAX
00101724  CALL    0x00101050                      ; iswxdigit
00101729  TEST    EAX,EAX
0010172b  JZ      0x00101751
0010172d  MOV     RAX,qword ptr [RBP + -0x8]
00101731  SHL     RAX,0x3
00101735  LEA     RDX,[RAX + 0x4]
00101739  MOV     RAX,qword ptr [RBP + -0x28]
0010173d  ADD     RAX,RDX
00101740  MOV     EAX,dword ptr [RAX]
00101742  MOV     EDI,EAX
00101744  CALL    0x00101050                      ; iswxdigit
00101749  TEST    EAX,EAX
0010174b  JNZ     0x001016ba
00101751  MOV     RAX,qword ptr [RBP + -0x8]
00101755  LEAVE
00101756  RET

; ---- globalReturnsTrue @ 0x00101757  (returns 1) ----
00101757  PUSH    RBP
00101758  MOV     RBP,RSP
0010175b  MOV     EAX,0x1
00101760  POP     RBP
00101761  RET

; ---- globalReturnsFalse @ 0x00101762  (returns 0) ----
00101762  PUSH    RBP
00101763  MOV     RBP,RSP
00101766  MOV     EAX,0x0
0010176b  POP     RBP
0010176c  RET

; ---- globalReturnsTrueOrFalse @ 0x0010176d  (returns rand() % 2) ----
0010176d  PUSH    RBP
0010176e  MOV     RBP,RSP
00101771  CALL    0x001010f0                      ; rand()
00101776  MOV     EDX,EAX
00101778  MOV     EAX,EDX
0010177a  SAR     EAX,0x1f
0010177d  SHR     EAX,0x1f
00101780  ADD     EDX,EAX
00101782  AND     EDX,0x1
00101785  SUB     EDX,EAX
00101787  MOV     EAX,EDX
00101789  POP     RBP
0010178a  RET

; ---- empty helper stubs (push rbp; mov rbp,rsp; nop; pop rbp; ret) ----
; All 18 are byte-identical empty void functions.
0010178b  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101792  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101799  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017a0  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017a7  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ae  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017b5  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017bc  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017c3  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ca  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017d1  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017d8  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017df  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017e6  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017ed  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017f4  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
001017fb  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET
00101802  PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET

; ============================================================================
; CRT / compiler-generated (context only, NOT application-defined)
; ============================================================================
; 0x00101020  .plt thunk:  PUSH qword[0x103ff0]; JMP qword[0x103ff8]
; 0x00101150  deregister_tm_clones (calls _ITM_deregisterTMCloneTable)
; 0x00101180  register_tm_clones   (calls _ITM_registerTMCloneTable)
; 0x00101000  _init (_DT_INIT) ; 0x001011c0 __do_global_dtors_aux ;
; 0x00101200  frame_dummy ; 0x0010180c _fini (_DT_FINI)

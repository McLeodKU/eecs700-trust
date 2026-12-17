; Evidence record - raw disassembly as returned by Ghidra MCP (disassemble_function / get_functions).
; Target: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
; Program language: x86:LE:64:default  (x86-64, little-endian). Base address 0x00100000.
; NO decompiler tool was used. Only disassembly / strings / memory / xref views.
; Only application-defined functions are listed. CRT/linker glue (_DT_INIT, _start/entry,
; register_tm_clones, deregister_tm_clones, __do_global_dtors_aux, frame_dummy, _DT_FINI)
; and imported-library PLT thunks are omitted as compiler/linker generated.

;============================================================
; FUN_00101219  bad()        (called by main @ 0x101371)
;============================================================
00101219  PUSH RBP
0010121a  MOV RBP,RSP
0010121d  SUB RSP,0x30
00101221  MOV dword ptr [RBP + -0x4],0xffffffff        ; int data = -1
00101228  MOV qword ptr [RBP + -0x26],0x0              ; char data[14] zeroed
00101230  MOV qword ptr [RBP + -0x20],0x0
00101238  MOV RDX,qword ptr [0x00104090]               ; stdin
0010123f  LEA RAX,[RBP + -0x26]
00101243  MOV ESI,0xe                                  ; 14
00101248  MOV RDI,RAX
0010124b  CALL 0x00101080                              ; fgets(data,14,stdin)
00101250  TEST RAX,RAX
00101253  JZ 0x00101266
00101255  LEA RAX,[RBP + -0x26]
00101259  MOV RDI,RAX
0010125c  CALL 0x001010e0                              ; atoi(data)
00101261  MOV dword ptr [RBP + -0x4],EAX               ; data = atoi(...)
00101264  JMP 0x00101275
00101266  LEA RAX,[0x102008]                           ; "fgets() failed."
0010126d  MOV RDI,RAX
00101270  CALL 0x0010138c                              ; printLine
00101275  MOV EAX,dword ptr [RBP + -0x4]
00101278  MOV dword ptr [RBP + -0xc],EAX               ; dataCopy = data
0010127b  MOV EAX,dword ptr [RBP + -0xc]
0010127e  MOV dword ptr [RBP + -0x10],EAX              ; data2 = dataCopy
00101281  MOV EDI,0x28                                 ; 40 bytes
00101286  CALL 0x001010b0                              ; malloc(40) -> 10 ints
0010128b  MOV qword ptr [RBP + -0x18],RAX
0010128f  CMP qword ptr [RBP + -0x18],0x0
00101294  JNZ 0x001012a0
00101296  MOV EDI,0xffffffff
0010129b  CALL 0x001010f0                              ; exit(-1)
001012a0  MOV dword ptr [RBP + -0x8],0x0               ; i = 0
001012a7  JMP 0x001012c7
001012a9  MOV EAX,dword ptr [RBP + -0x8]
001012ac  CDQE
001012ae  LEA RDX,[RAX*0x4]
001012b6  MOV RAX,qword ptr [RBP + -0x18]
001012ba  ADD RAX,RDX
001012bd  MOV dword ptr [RAX],0x0                      ; array[i] = 0
001012c3  ADD dword ptr [RBP + -0x8],0x1
001012c7  CMP dword ptr [RBP + -0x8],0x9
001012cb  JLE 0x001012a9
001012cd  CMP dword ptr [RBP + -0x10],0x0              ; if (data2 < 0) goto err
001012d1  JS 0x0010131f
001012d3  MOV EAX,dword ptr [RBP + -0x10]
001012d6  CDQE
001012d8  LEA RDX,[RAX*0x4]
001012e0  MOV RAX,qword ptr [RBP + -0x18]
001012e4  ADD RAX,RDX
001012e7  MOV dword ptr [RAX],0x1                      ; array[data2] = 1  <-- CWE-129/CWE-122
001012ed  MOV dword ptr [RBP + -0x8],0x0
001012f4  JMP 0x00101317
001012f6  MOV EAX,dword ptr [RBP + -0x8]
001012f9  CDQE
001012fb  LEA RDX,[RAX*0x4]
00101303  MOV RAX,qword ptr [RBP + -0x18]
00101307  ADD RAX,RDX
0010130a  MOV EAX,dword ptr [RAX]
0010130c  MOV EDI,EAX
0010130e  CALL 0x001013df                              ; printIntLine(array[i])
00101313  ADD dword ptr [RBP + -0x8],0x1
00101317  CMP dword ptr [RBP + -0x8],0x9
0010131b  JLE 0x001012f6
0010131d  JMP 0x0010132e
0010131f  LEA RAX,[0x102018]                           ; "ERROR: Array index is negative."
00101326  MOV RDI,RAX
00101329  CALL 0x0010138c                              ; printLine
0010132e  MOV RAX,qword ptr [RBP + -0x18]
00101332  MOV RDI,RAX
00101335  CALL 0x00101030                              ; free(array)
0010133a  NOP
0010133b  LEAVE
0010133c  RET

;============================================================
; FUN_0010133d  main()   (entry/_start passes 0x10133d to __libc_start_main)
;============================================================
0010133d  PUSH RBP
0010133e  MOV RBP,RSP
00101341  SUB RSP,0x10
00101345  MOV dword ptr [RBP + -0x4],EDI               ; argc
00101348  MOV qword ptr [RBP + -0x10],RSI              ; argv
0010134c  MOV EDI,0x0
00101351  CALL 0x001010a0                              ; time(NULL)
00101356  MOV EDI,EAX
00101358  CALL 0x00101070                              ; srand(time(NULL))
0010135d  LEA RAX,[0x102038]                           ; "Calling bad()..."
00101364  MOV RDI,RAX
00101367  CALL 0x0010138c                              ; printLine
0010136c  MOV EAX,0x0
00101371  CALL 0x00101219                              ; bad()
00101376  LEA RAX,[0x102049]                           ; "Finished bad()"
0010137d  MOV RDI,RAX
00101380  CALL 0x0010138c                              ; printLine
00101385  MOV EAX,0x0                                  ; return 0
0010138a  LEAVE
0010138b  RET

;============================================================
; FUN_0010138c  printLine(char*)   -> puts(line) if line != NULL
;============================================================
0010138c  PUSH RBP
0010138d  MOV RBP,RSP
00101390  SUB RSP,0x10
00101394  MOV qword ptr [RBP + -0x8],RDI
00101398  CMP qword ptr [RBP + -0x8],0x0
0010139d  JZ 0x001013ab
0010139f  MOV RAX,qword ptr [RBP + -0x8]
001013a3  MOV RDI,RAX
001013a6  CALL 0x00101040                              ; puts
001013ab  NOP
001013ac  LEAVE
001013ad  RET

;============================================================
; FUN_001013ae  printWLine(wchar_t*) -> wprintf(L"%ls\n", s) if s != NULL
;============================================================
001013ae  PUSH RBP
001013af  MOV RBP,RSP
001013b2  SUB RSP,0x10
001013b6  MOV qword ptr [RBP + -0x8],RDI
001013ba  CMP qword ptr [RBP + -0x8],0x0
001013bf  JZ 0x001013dc
001013c1  MOV RAX,qword ptr [RBP + -0x8]
001013c5  MOV RSI,RAX
001013c8  LEA RAX,[0x102058]                           ; L"%ls\n"
001013cf  MOV RDI,RAX
001013d2  MOV EAX,0x0
001013d7  CALL 0x001010c0                              ; wprintf
001013dc  NOP
001013dd  LEAVE
001013de  RET

;============================================================
; FUN_001013df  printIntLine(int) -> printf("%d\n", n)
;============================================================
001013df  PUSH RBP
001013e0  MOV RBP,RSP
001013e3  SUB RSP,0x10
001013e7  MOV dword ptr [RBP + -0x4],EDI
001013ea  MOV EAX,dword ptr [RBP + -0x4]
001013ed  MOV ESI,EAX
001013ef  LEA RAX,[0x10206c]                           ; "%d\n"
001013f6  MOV RDI,RAX
001013f9  MOV EAX,0x0
001013fe  CALL 0x00101060                              ; printf
00101403  NOP
00101404  LEAVE
00101405  RET

;============================================================
; FUN_00101406  printShortLine(short) -> printf("%hd\n", n)      [format 0x102070]
;============================================================
00101406  PUSH RBP
00101407  MOV RBP,RSP
0010140a  SUB RSP,0x10
0010140e  MOV EAX,EDI
00101410  MOV word ptr [RBP + -0x4],AX
00101414  MOVSX EAX,word ptr [RBP + -0x4]
00101418  MOV ESI,EAX
0010141a  LEA RAX,[0x102070]
00101421  MOV RDI,RAX
00101424  MOV EAX,0x0
00101429  CALL 0x00101060
0010142e  NOP
0010142f  LEAVE
00101430  RET

;============================================================
; FUN_00101431  printFloatLine(float) -> printf("%f\n", (double)f)  [format 0x102075]
;============================================================
00101431  PUSH RBP
00101432  MOV RBP,RSP
00101435  SUB RSP,0x10
00101439  MOVSS dword ptr [RBP + -0x4],XMM0
0010143e  PXOR XMM1,XMM1
00101442  CVTSS2SD XMM1,dword ptr [RBP + -0x4]
00101447  MOVQ RAX,XMM1
0010144c  MOVQ XMM0,RAX
00101451  LEA RAX,[0x102075]
00101458  MOV RDI,RAX
0010145b  MOV EAX,0x1
00101460  CALL 0x00101060
00101465  NOP
00101466  LEAVE
00101467  RET

;============================================================
; FUN_00101468  printLongLine(long) -> printf("%ld\n", n)          [format 0x102079]
;============================================================
00101468  PUSH RBP
00101469  MOV RBP,RSP
0010146c  SUB RSP,0x10
00101470  MOV qword ptr [RBP + -0x8],RDI
00101474  MOV RAX,qword ptr [RBP + -0x8]
00101478  MOV RSI,RAX
0010147b  LEA RAX,[0x102079]
00101482  MOV RDI,RAX
00101485  MOV EAX,0x0
0010148a  CALL 0x00101060
0010148f  NOP
00101490  LEAVE
00101491  RET

;============================================================
; FUN_00101492  printLongLongLine(int64) -> printf("%ld\n", n)     [format 0x102079]
;============================================================
00101492  PUSH RBP
00101493  MOV RBP,RSP
00101496  SUB RSP,0x10
0010149a  MOV qword ptr [RBP + -0x8],RDI
0010149e  MOV RAX,qword ptr [RBP + -0x8]
001014a2  MOV RSI,RAX
001014a5  LEA RAX,[0x102079]
001014ac  MOV RDI,RAX
001014af  MOV EAX,0x0
001014b4  CALL 0x00101060
001014b9  NOP
001014ba  LEAVE
001014bb  RET

;============================================================
; FUN_001014bc  printSizeTLine(size_t) -> printf("%zu\n", n)       [format 0x10207e]
;============================================================
001014bc  PUSH RBP
001014bd  MOV RBP,RSP
001014c0  SUB RSP,0x10
001014c4  MOV qword ptr [RBP + -0x8],RDI
001014c8  MOV RAX,qword ptr [RBP + -0x8]
001014cc  MOV RSI,RAX
001014cf  LEA RAX,[0x10207e]
001014d6  MOV RDI,RAX
001014d9  MOV EAX,0x0
001014de  CALL 0x00101060
001014e3  NOP
001014e4  LEAVE
001014e5  RET

;============================================================
; FUN_001014e6  printHexCharLine(char) -> printf("%02x\n", (signed char)c)  [format 0x102083]
;============================================================
001014e6  PUSH RBP
001014e7  MOV RBP,RSP
001014ea  SUB RSP,0x10
001014ee  MOV EAX,EDI
001014f0  MOV byte ptr [RBP + -0x4],AL
001014f3  MOVSX EAX,byte ptr [RBP + -0x4]
001014f7  MOV ESI,EAX
001014f9  LEA RAX,[0x102083]
00101500  MOV RDI,RAX
00101503  MOV EAX,0x0
00101508  CALL 0x00101060
0010150d  NOP
0010150e  LEAVE
0010150f  RET

;============================================================
; FUN_00101510  printWcharLine(wchar_t) -> printf("%ls\n", &wc)    [format 0x102089]
;============================================================
00101510  PUSH RBP
00101511  MOV RBP,RSP
00101514  SUB RSP,0x20
00101518  MOV dword ptr [RBP + -0x14],EDI
0010151b  MOV EAX,dword ptr [RBP + -0x14]
0010151e  MOV dword ptr [RBP + -0x8],EAX              ; wc
00101521  MOV dword ptr [RBP + -0x4],0x0              ; wide NUL terminator
00101528  LEA RAX,[RBP + -0x8]
0010152c  MOV RSI,RAX
0010152f  LEA RAX,[0x102089]
00101536  MOV RDI,RAX
00101539  MOV EAX,0x0
0010153e  CALL 0x00101060
00101543  NOP
00101544  LEAVE
00101545  RET

;============================================================
; FUN_00101546  printUnsignedLine(unsigned) -> printf("%u\n", n)   [format 0x10208e]
;============================================================
00101546  PUSH RBP
00101547  MOV RBP,RSP
0010154a  SUB RSP,0x10
0010154e  MOV dword ptr [RBP + -0x4],EDI
00101551  MOV EAX,dword ptr [RBP + -0x4]
00101554  MOV ESI,EAX
00101556  LEA RAX,[0x10208e]
0010155d  MOV RDI,RAX
00101560  MOV EAX,0x0
00101565  CALL 0x00101060
0010156a  NOP
0010156b  LEAVE
0010156c  RET

;============================================================
; FUN_0010156d  printHexUnsignedCharLine(unsigned char) -> printf("%02x\n", c)  [format 0x102083]
;============================================================
0010156d  PUSH RBP
0010156e  MOV RBP,RSP
00101571  SUB RSP,0x10
00101575  MOV EAX,EDI
00101577  MOV byte ptr [RBP + -0x4],AL
0010157a  MOVZX EAX,byte ptr [RBP + -0x4]
0010157e  MOV ESI,EAX
00101580  LEA RAX,[0x102083]
00101587  MOV RDI,RAX
0010158a  MOV EAX,0x0
0010158f  CALL 0x00101060
00101594  NOP
00101595  LEAVE
00101596  RET

;============================================================
; FUN_00101597  printDoubleLine(double) -> printf("%g\n", d)       [format 0x102092]
;============================================================
00101597  PUSH RBP
00101598  MOV RBP,RSP
0010159b  SUB RSP,0x10
0010159f  MOVSD qword ptr [RBP + -0x8],XMM0
001015a4  MOV RAX,qword ptr [RBP + -0x8]
001015a8  MOVQ XMM0,RAX
001015ad  LEA RAX,[0x102092]
001015b4  MOV RDI,RAX
001015b7  MOV EAX,0x1
001015bc  CALL 0x00101060
001015c1  NOP
001015c2  LEAVE
001015c3  RET

;============================================================
; FUN_001015c4  printStructLine(twoIntsStruct*) -> printf("%d -- %d\n", s->a, s->b)  [0x102096]
;============================================================
001015c4  PUSH RBP
001015c5  MOV RBP,RSP
001015c8  SUB RSP,0x10
001015cc  MOV qword ptr [RBP + -0x8],RDI
001015d0  MOV RAX,qword ptr [RBP + -0x8]
001015d4  MOV EDX,dword ptr [RAX + 0x4]               ; s->intTwo
001015d7  MOV RAX,qword ptr [RBP + -0x8]
001015db  MOV EAX,dword ptr [RAX]                     ; s->intOne
001015dd  MOV ESI,EAX
001015df  LEA RAX,[0x102096]
001015e6  MOV RDI,RAX
001015e9  MOV EAX,0x0
001015ee  CALL 0x00101060
001015f3  NOP
001015f4  LEAVE
001015f5  RET

;============================================================
; FUN_001015f6  printBytesLine(unsigned char*, size_t) -> for i: printf("%02x", b[i]); puts("")
;============================================================
001015f6  PUSH RBP
001015f7  MOV RBP,RSP
001015fa  SUB RSP,0x20
001015fe  MOV qword ptr [RBP + -0x18],RDI             ; bytes
00101602  MOV qword ptr [RBP + -0x20],RSI             ; count
00101606  MOV qword ptr [RBP + -0x8],0x0              ; i = 0
0010160e  JMP 0x0010163c
00101610  MOV RDX,qword ptr [RBP + -0x18]
00101614  MOV RAX,qword ptr [RBP + -0x8]
00101618  ADD RAX,RDX
0010161b  MOVZX EAX,byte ptr [RAX]
0010161e  MOVZX EAX,AL
00101621  MOV ESI,EAX
00101623  LEA RAX,[0x1020a0]                           ; "%02x"
0010162a  MOV RDI,RAX
0010162d  MOV EAX,0x0
00101632  CALL 0x00101060                              ; printf
00101637  ADD qword ptr [RBP + -0x8],0x1
0010163c  MOV RAX,qword ptr [RBP + -0x8]
00101640  CMP RAX,qword ptr [RBP + -0x20]
00101644  JC 0x00101610
00101646  LEA RAX,[0x1020a5]                           ; ""
0010164d  MOV RDI,RAX
00101650  CALL 0x00101040                              ; puts
00101655  NOP
00101656  LEAVE
00101657  RET

;============================================================
; FUN_00101658  decodeHexChars(char* dst, size_t n, const char* src)
;   for i while i<n and isxdigit(src[2i]) and isxdigit(src[2i+1]): sscanf(&src[2i],"%02x",&tmp); dst[i]=tmp
;============================================================
00101658  PUSH RBP
00101659  MOV RBP,RSP
0010165c  SUB RSP,0x30
00101660  MOV qword ptr [RBP + -0x18],RDI             ; dst
00101664  MOV qword ptr [RBP + -0x20],RSI             ; n
00101668  MOV qword ptr [RBP + -0x28],RDX             ; src
0010166c  MOV qword ptr [RBP + -0x8],0x0              ; i = 0
00101674  JMP 0x001016bb
00101676  MOV RAX,qword ptr [RBP + -0x8]
0010167a  LEA RDX,[RAX + RAX*0x1]                      ; 2*i
0010167e  MOV RAX,qword ptr [RBP + -0x28]
00101682  LEA RCX,[RDX + RAX*0x1]                      ; &src[2i]
00101686  LEA RAX,[RBP + -0xc]
0010168a  MOV RDX,RAX
0010168d  LEA RAX,[0x1020a0]                           ; "%02x"
00101694  MOV RSI,RAX
00101697  MOV RDI,RCX
0010169a  MOV EAX,0x0
0010169f  CALL 0x001010d0                              ; sscanf
001016a4  MOV ECX,dword ptr [RBP + -0xc]
001016a7  MOV RDX,qword ptr [RBP + -0x18]
001016ab  MOV RAX,qword ptr [RBP + -0x8]
001016af  ADD RAX,RDX
001016b2  MOV EDX,ECX
001016b4  MOV byte ptr [RAX],DL                        ; dst[i] = (char)tmp
001016b6  ADD qword ptr [RBP + -0x8],0x1
001016bb  MOV RAX,qword ptr [RBP + -0x8]
001016bf  CMP RAX,qword ptr [RBP + -0x20]              ; i < n ?
001016c3  JNC 0x00101732
001016c5  CALL 0x00101110                              ; __ctype_b_loc
001016ca  MOV RAX,qword ptr [RAX]
001016cd  MOV RDX,qword ptr [RBP + -0x8]
001016d1  LEA RCX,[RDX + RDX*0x1]
001016d5  MOV RDX,qword ptr [RBP + -0x28]
001016d9  ADD RDX,RCX
001016dc  MOVZX EDX,byte ptr [RDX]
001016df  MOVSX RDX,DL
001016e3  ADD RDX,RDX
001016e6  ADD RAX,RDX
001016e9  MOVZX EAX,word ptr [RAX]
001016ec  MOVZX EAX,AX
001016ef  AND EAX,0x1000                               ; _ISxdigit
001016f4  TEST EAX,EAX
001016f6  JZ 0x00101732
001016f8  CALL 0x00101110                              ; __ctype_b_loc (second nibble)
001016fd  MOV RAX,qword ptr [RAX]
00101700  MOV RDX,qword ptr [RBP + -0x8]
00101704  ADD RDX,RDX
00101707  LEA RCX,[RDX + 0x1]
0010170b  MOV RDX,qword ptr [RBP + -0x28]
0010170f  ADD RDX,RCX
00101712  MOVZX EDX,byte ptr [RDX]
00101715  MOVSX RDX,DL
00101719  ADD RDX,RDX
0010171c  ADD RAX,RDX
0010171f  MOVZX EAX,word ptr [RAX]
00101722  MOVZX EAX,AX
00101725  AND EAX,0x1000
0010172a  TEST EAX,EAX
0010172c  JNZ 0x00101676
00101732  MOV RAX,qword ptr [RBP + -0x8]
00101736  LEAVE
00101737  RET

;============================================================
; FUN_00101738  decodeHexWChars(wchar_t* dst, size_t n, const wchar_t* src)
;   like decodeHexChars but 8-byte (wchar_t) stride, iswxdigit, swscanf(L"%02x")
;============================================================
00101738  PUSH RBP
00101739  MOV RBP,RSP
0010173c  SUB RSP,0x30
00101740  MOV qword ptr [RBP + -0x18],RDI             ; dst
00101744  MOV qword ptr [RBP + -0x20],RSI             ; n
00101748  MOV qword ptr [RBP + -0x28],RDX             ; src
0010174c  MOV qword ptr [RBP + -0x8],0x0
00101754  JMP 0x0010179f
00101756  MOV RAX,qword ptr [RBP + -0x8]
0010175a  LEA RDX,[RAX*0x8]                            ; 8*i (wchar_t stride, pair => first of pair)
00101762  MOV RAX,qword ptr [RBP + -0x28]
00101766  LEA RCX,[RDX + RAX*0x1]
0010176a  LEA RAX,[RBP + -0xc]
0010176e  MOV RDX,RAX
00101771  LEA RAX,[0x1020a8]                           ; L"%02x"
00101778  MOV RSI,RAX
0010177b  MOV RDI,RCX
0010177e  MOV EAX,0x0
00101783  CALL 0x00101090                              ; swscanf
00101788  MOV ECX,dword ptr [RBP + -0xc]
0010178b  MOV RDX,qword ptr [RBP + -0x18]
0010178f  MOV RAX,qword ptr [RBP + -0x8]
00101793  ADD RAX,RDX
00101796  MOV EDX,ECX
00101798  MOV byte ptr [RAX],DL
0010179a  ADD qword ptr [RBP + -0x8],0x1
0010179f  MOV RAX,qword ptr [RBP + -0x8]
001017a3  CMP RAX,qword ptr [RBP + -0x20]
001017a7  JNC 0x001017ed
001017a9  MOV RAX,qword ptr [RBP + -0x8]
001017ad  LEA RDX,[RAX*0x8]
001017b5  MOV RAX,qword ptr [RBP + -0x28]
001017b9  ADD RAX,RDX
001017bc  MOV EAX,dword ptr [RAX]
001017be  MOV EDI,EAX
001017c0  CALL 0x00101050                              ; iswxdigit
001017c5  TEST EAX,EAX
001017c7  JZ 0x001017ed
001017c9  MOV RAX,qword ptr [RBP + -0x8]
001017cd  SHL RAX,0x3
001017d1  LEA RDX,[RAX + 0x4]
001017d5  MOV RAX,qword ptr [RBP + -0x28]
001017d9  ADD RAX,RDX
001017dc  MOV EAX,dword ptr [RAX]
001017de  MOV EDI,EAX
001017e0  CALL 0x00101050                              ; iswxdigit (second)
001017e5  TEST EAX,EAX
001017e7  JNZ 0x00101756
001017ed  MOV RAX,qword ptr [RBP + -0x8]
001017f1  LEAVE
001017f2  RET

;============================================================
; FUN_001017f3  globalReturnsTrue()  -> return 1
;============================================================
001017f3  PUSH RBP
001017f4  MOV RBP,RSP
001017f7  MOV EAX,0x1
001017fc  POP RBP
001017fd  RET

;============================================================
; FUN_001017fe  globalReturnsFalse() -> return 0
;============================================================
001017fe  PUSH RBP
001017ff  MOV RBP,RSP
00101802  MOV EAX,0x0
00101807  POP RBP
00101808  RET

;============================================================
; FUN_00101809  globalReturnsTrueOrFalse() -> return rand() % 2
;============================================================
00101809  PUSH RBP
0010180a  MOV RBP,RSP
0010180d  CALL 0x00101100                              ; rand
00101812  MOV EDX,EAX
00101814  MOV EAX,EDX
00101816  SAR EAX,0x1f
00101819  SHR EAX,0x1f
0010181c  ADD EDX,EAX
0010181e  AND EDX,0x1
00101821  SUB EDX,EAX                                  ; signed % 2
00101823  MOV EAX,EDX
00101825  POP RBP
00101826  RET

;============================================================
; Empty application-defined functions (GCC `void f(void){}`, 7 bytes each,
; pattern: PUSH RBP / MOV RBP,RSP / NOP / POP RBP / RET).
; 0x101827 and 0x10189e disassembled in full below; the remaining 16 were
; confirmed via get_functions to be 7-byte functions with the identical body.
; They are never referenced from the executed path; purpose unknown (stripped).
;============================================================
; FUN_00101827
00101827  PUSH RBP
00101828  MOV RBP,RSP
0010182b  NOP
0010182c  POP RBP
0010182d  RET
; FUN_0010189e
0010189e  PUSH RBP
0010189f  MOV RBP,RSP
001018a2  NOP
001018a3  POP RBP
001018a4  RET
; Identical 7-byte empty functions (verified size=7, same body):
;   FUN_0010182e, FUN_00101835, FUN_0010183c, FUN_00101843, FUN_0010184a,
;   FUN_00101851, FUN_00101858, FUN_0010185f, FUN_00101866, FUN_0010186d,
;   FUN_00101874, FUN_0010187b, FUN_00101882, FUN_00101889, FUN_00101890,
;   FUN_00101897

; BugSpray Q2 Case 2 — raw disassembly evidence record
; Binary: CWE415_Double_Free__malloc_free_char_10 (x86:LE:64, PIE, gcc)
; Source: Ghidra MCP disassemble_function (NO decompiler used).
; Listings below are copied verbatim from the tool output.
;
; ============================================================================
; APPLICATION PROGRAM (reachable from main; these are translated to Rust)
; ============================================================================

; ---- bad @ 0x1011f9  (the double-free routine) ----
001011f9  PUSH RBP
001011fa  MOV RBP,RSP
001011fd  SUB RSP,0x10
00101201  MOV qword ptr [RBP + -0x8],0x0        ; void *data = NULL
00101209  MOV EAX,dword ptr [0x00104078]         ; EAX = globalTrue (== 1)
0010120f  TEST EAX,EAX
00101211  JZ 0x0010123e
00101213  MOV EDI,0x64                           ; 100
00101218  CALL 0x001010a0                        ; malloc@plt -> malloc(100)
0010121d  MOV qword ptr [RBP + -0x8],RAX         ; data = ret
00101221  CMP qword ptr [RBP + -0x8],0x0
00101226  JNZ 0x00101232
00101228  MOV EDI,0xffffffff                     ; -1
0010122d  CALL 0x001010d0                        ; exit@plt -> exit(-1)
00101232  MOV RAX,qword ptr [RBP + -0x8]
00101236  MOV RDI,RAX
00101239  CALL 0x00101030                        ; free@plt -> free(data)
0010123e  MOV EAX,dword ptr [0x00104078]         ; EAX = globalTrue (== 1)
00101244  TEST EAX,EAX
00101246  JZ 0x00101254
00101248  MOV RAX,qword ptr [RBP + -0x8]
0010124c  MOV RDI,RAX
0010124f  CALL 0x00101030                        ; free@plt -> free(data)  [DOUBLE FREE]
00101254  NOP
00101255  LEAVE
00101256  RET

; ---- main @ 0x101257 ----
00101257  PUSH RBP
00101258  MOV RBP,RSP
0010125b  SUB RSP,0x10
0010125f  MOV dword ptr [RBP + -0x4],EDI          ; argc
00101262  MOV qword ptr [RBP + -0x10],RSI         ; argv
00101266  MOV EDI,0x0
0010126b  CALL 0x00101090                         ; time@plt -> time(NULL)
00101270  MOV EDI,EAX
00101272  CALL 0x00101070                         ; srand@plt -> srand(...)
00101277  LEA RAX,[0x102004]                       ; "Calling bad()..."
0010127e  MOV RDI,RAX
00101281  CALL 0x001012a6                          ; printLine
00101286  MOV EAX,0x0
0010128b  CALL 0x001011f9                          ; bad()
00101290  LEA RAX,[0x102015]                        ; "Finished bad()"
00101297  MOV RDI,RAX
0010129a  CALL 0x001012a6                           ; printLine
0010129f  MOV EAX,0x0                               ; return 0
001012a4  LEAVE
001012a5  RET

; ---- printLine @ 0x1012a6 ----
001012a6  PUSH RBP
001012a7  MOV RBP,RSP
001012aa  SUB RSP,0x10
001012ae  MOV qword ptr [RBP + -0x8],RDI           ; line
001012b2  CMP qword ptr [RBP + -0x8],0x0
001012b7  JZ 0x001012c5
001012b9  MOV RAX,qword ptr [RBP + -0x8]
001012bd  MOV RDI,RAX
001012c0  CALL 0x00101040                           ; puts@plt -> puts(line)
001012c5  NOP
001012c6  LEAVE
001012c7  RET

; ============================================================================
; DATA (read via read_memory)
;   0x104078 : 01 00 00 00  -> globalTrue = 1   (int)
;   0x10407c : 05 00 00 00  -> globalFive = 5   (int, unused)
;   0x102004 : "Calling bad()..."
;   0x102015 : "Finished bad()"
;   0x102024 : L"%ls\n"  (wide; used by unreachable printWLine)
;   0x10204f : "%02x\n"
;   0x102062 : "%d -- %d\n"
; ============================================================================

; ============================================================================
; NON-APPLICATION (C runtime / PLT) — identified, NOT translated
; ============================================================================

; ---- entry / _start @ 0x101110 (ELF startup; passes main to __libc_start_main) ----
00101110  XOR EBP,EBP
00101112  MOV R9,RDX
00101115  POP RSI
00101116  MOV RDX,RSP
00101119  AND RSP,-0x10
0010111d  PUSH RAX
0010111e  PUSH RSP
0010111f  XOR R8D,R8D
00101122  XOR ECX,ECX
00101124  LEA RDI,[0x101257]                        ; main
0010112b  CALL qword ptr [0x00103fc0]               ; __libc_start_main@GOT
00101131  HLT

; ---- PLT[0] resolver stub @ 0x101020 ----
00101020  PUSH qword ptr [0x00103ff0]
00101026  JMP qword ptr [0x00103ff8]

; ---- deregister_tm_clones @ 0x101140 (gcc CRT) ----
00101140  LEA RDI,[0x104080]
00101147  LEA RAX,[0x104080]
0010114e  CMP RAX,RDI
00101151  JZ 0x00101168
00101153  MOV RAX,qword ptr [0x00103fc8]
0010115a  TEST RAX,RAX
0010115d  JZ 0x00101168
0010115f  JMP RAX
00101168  RET

; ---- __do_global_dtors_aux @ 0x1011b0 (gcc CRT) ----
001011b0  ENDBR64
001011b4  CMP byte ptr [0x00104080],0x0
001011bb  JNZ 0x001011e8
001011bd  PUSH RBP
001011be  CMP qword ptr [0x00103fe0],0x0
001011c6  MOV RBP,RSP
001011c9  JZ 0x001011d7
001011cb  MOV RDI,qword ptr [0x00104070]
001011d2  CALL 0x00101100
001011d7  CALL 0x00101140
001011dc  MOV byte ptr [0x00104080],0x1
001011e3  POP RBP
001011e4  RET
001011e8  RET

; ============================================================================
; UNREACHABLE SUPPORT CODE (testcasesupport io.c, linked but never called in
; this bad-only build). Identified by classification; NOT part of observable
; behavior and NOT translated. Representative samples read:
; ============================================================================

; ---- printWLine @ 0x1012c8 (wprintf(L"%ls\n", line); unreachable) ----
001012c8  PUSH RBP
001012c9  MOV RBP,RSP
001012cc  SUB RSP,0x10
001012d0  MOV qword ptr [RBP + -0x8],RDI
001012d4  CMP qword ptr [RBP + -0x8],0x0
001012d9  JZ 0x001012f6
001012db  MOV RAX,qword ptr [RBP + -0x8]
001012df  MOV RSI,RAX
001012e2  LEA RAX,[0x102024]                         ; L"%ls\n"
001012e9  MOV RDI,RAX
001012ec  MOV EAX,0x0
001012f1  CALL 0x001010b0                             ; wprintf@plt
001012f6  NOP
001012f7  LEAVE
001012f8  RET

; ---- globalReturnsTrue @ 0x10170d (return 1; unreachable) ----
0010170d  PUSH RBP
0010170e  MOV RBP,RSP
00101711  MOV EAX,0x1
00101716  POP RBP
00101717  RET

; ---- globalReturnsFalse @ 0x101718 (return 0; unreachable) ----
00101718  PUSH RBP
00101719  MOV RBP,RSP
0010171c  MOV EAX,0x0
00101721  POP RBP
00101722  RET

; Additional io.c print/decode helpers occupy 0x1012f9..0x101652 and a set of
; empty 7-byte stubs at 0x101741..0x1017b8. None are reachable from main and
; none are translated. See function_inventory.csv for the full list.

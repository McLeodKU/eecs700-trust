; Raw disassembly as returned by Ghidra MCP (disassemble_function).
; NO decompiler / pseudo-C was used. Evidence record only.
; Binary: CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17
; Format: ELF x86:LE:64 (little-endian, 64-bit), base 0x00100000
;
; Scope: application functions reachable from the program entry point in this
; OMITGOOD build. main() calls only bad(); bad() calls printIntLine/printLine
; and __isoc99_fscanf. The remaining ~36 non-CRT functions (io.c/testcase
; support helpers and good* routines) are never called from the entry point
; (dead code in this build) and were not disassembled/translated.
;
; Referenced rodata (read via read_memory):
;   0x00102008 = "%d"                               (fscanf format)
;   0x00102010 = "ERROR: Array index is negative."
;   0x00102030 = "Calling bad()..."
;   0x00102041 = "Finished bad()"
;   0x00102064 = "%d\n"                             (printIntLine printf format)
;   stdin pointer @ 0x00104070

; ===== entry (_start) @ 001010f0  [CRT, program entry; locates main] =====
001010f0  XOR EBP,EBP
001010f2  MOV R9,RDX
001010f5  POP RSI
001010f6  MOV RDX,RSP
001010f9  AND RSP,-0x10
001010fd  PUSH RAX
001010fe  PUSH RSP
001010ff  XOR R8D,R8D
00101102  XOR ECX,ECX
00101104  LEA RDI,[0x10128d]            ; main
0010110b  CALL qword ptr [0x00103fc0]   ; __libc_start_main
00101111  HLT

; ===== main @ 0010128d  (FUN_0010128d) =====
0010128d  PUSH RBP
0010128e  MOV RBP,RSP
00101291  SUB RSP,0x10
00101295  MOV dword ptr [RBP + -0x4],EDI       ; argc
00101298  MOV qword ptr [RBP + -0x10],RSI       ; argv
0010129c  MOV EDI,0x0
001012a1  CALL 0x00101090                        ; time(0)
001012a6  MOV EDI,EAX
001012a8  CALL 0x00101070                        ; srand(time(0))
001012ad  LEA RAX,[0x102030]                     ; "Calling bad()..."
001012b4  MOV RDI,RAX
001012b7  CALL 0x001012dc                        ; printLine
001012bc  MOV EAX,0x0
001012c1  CALL 0x001011d9                        ; bad()
001012c6  LEA RAX,[0x102041]                     ; "Finished bad()"
001012cd  MOV RDI,RAX
001012d0  CALL 0x001012dc                        ; printLine
001012d5  MOV EAX,0x0
001012da  LEAVE
001012db  RET

; ===== bad @ 001011d9  (FUN_001011d9) =====
; stack frame SUB RSP,0x40
;   [RBP-0x40] int buffer[10]   (zeroed via PXOR/MOVAPS/MOVQ)
;   [RBP-0x10] int data   (init 0xffffffff = -1)
;   [RBP-0x0c] int k      (inner print loop)
;   [RBP-0x08] int j      (outer loop, runs once: j<=0)
;   [RBP-0x04] int i      (fscanf loop, runs once: i<=0)
001011d9  PUSH RBP
001011da  MOV RBP,RSP
001011dd  SUB RSP,0x40
001011e1  MOV dword ptr [RBP + -0x10],0xffffffff   ; data = -1
001011e8  MOV dword ptr [RBP + -0x4],0x0           ; i = 0
001011ef  JMP 0x00101217
001011f1  MOV RAX,qword ptr [0x00104070]           ; stdin
001011f8  LEA RDX,[RBP + -0x10]                     ; &data
001011fc  LEA RCX,[0x102008]                        ; "%d"
00101203  MOV RSI,RCX
00101206  MOV RDI,RAX
00101209  MOV EAX,0x0
0010120e  CALL 0x00101030                           ; __isoc99_fscanf(stdin,"%d",&data)
00101213  ADD dword ptr [RBP + -0x4],0x1            ; i++
00101217  CMP dword ptr [RBP + -0x4],0x0
0010121b  JLE 0x001011f1                            ; while i<=0
0010121d  MOV dword ptr [RBP + -0x8],0x0            ; j = 0
00101224  JMP 0x00101283
00101226  PXOR XMM0,XMM0
0010122a  MOVAPS xmmword ptr [RBP + -0x40],XMM0     ; buffer[0..3]=0
0010122e  MOVAPS xmmword ptr [RBP + -0x30],XMM0     ; buffer[4..7]=0
00101232  MOVQ qword ptr [RBP + -0x20],XMM0         ; buffer[8..9]=0
00101237  MOV EAX,dword ptr [RBP + -0x10]           ; data
0010123a  TEST EAX,EAX
0010123c  JS 0x00101270                             ; if data < 0 -> error branch
0010123e  MOV EAX,dword ptr [RBP + -0x10]           ; data
00101241  CDQE
00101243  MOV dword ptr [RBP + RAX*0x4 + -0x40],0x1 ; buffer[data] = 1  <-- CWE-129 OOB write (no upper bound)
0010124b  MOV dword ptr [RBP + -0xc],0x0            ; k = 0
00101252  JMP 0x00101268
00101254  MOV EAX,dword ptr [RBP + -0xc]            ; k
00101257  CDQE
00101259  MOV EAX,dword ptr [RBP + RAX*0x4 + -0x40] ; buffer[k]
0010125d  MOV EDI,EAX
0010125f  CALL 0x0010132f                           ; printIntLine(buffer[k])
00101264  ADD dword ptr [RBP + -0xc],0x1            ; k++
00101268  CMP dword ptr [RBP + -0xc],0x9
0010126c  JLE 0x00101254                            ; while k<=9  (10 elements)
0010126e  JMP 0x0010127f
00101270  LEA RAX,[0x102010]                        ; "ERROR: Array index is negative."
00101277  MOV RDI,RAX
0010127a  CALL 0x001012dc                           ; printLine
0010127f  ADD dword ptr [RBP + -0x8],0x1            ; j++
00101283  CMP dword ptr [RBP + -0x8],0x0
00101287  JLE 0x00101226                            ; while j<=0
00101289  NOP
0010128a  NOP
0010128b  LEAVE
0010128c  RET

; ===== printLine @ 001012dc  (FUN_001012dc) =====
001012dc  PUSH RBP
001012dd  MOV RBP,RSP
001012e0  SUB RSP,0x10
001012e4  MOV qword ptr [RBP + -0x8],RDI       ; line
001012e8  CMP qword ptr [RBP + -0x8],0x0
001012ed  JZ 0x001012fb                         ; if (line != NULL)
001012ef  MOV RAX,qword ptr [RBP + -0x8]
001012f3  MOV RDI,RAX
001012f6  CALL 0x00101040                       ; puts(line)
001012fb  NOP
001012fc  LEAVE
001012fd  RET

; ===== printIntLine @ 0010132f  (FUN_0010132f) =====
0010132f  PUSH RBP
00101330  MOV RBP,RSP
00101333  SUB RSP,0x10
00101337  MOV dword ptr [RBP + -0x4],EDI       ; intIntLine arg
0010133a  MOV EAX,dword ptr [RBP + -0x4]
0010133d  MOV ESI,EAX
0010133f  LEA RAX,[0x102064]                    ; "%d\n"
00101346  MOV RDI,RAX
00101349  MOV EAX,0x0
0010134e  CALL 0x00101060                       ; printf("%d\n", val)
00101353  NOP
00101354  LEAVE
00101355  RET

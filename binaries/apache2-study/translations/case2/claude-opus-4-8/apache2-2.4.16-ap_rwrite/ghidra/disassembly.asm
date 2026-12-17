; BugSpray Q2 Case 2 — raw GhidraMCP disassembly (evidence record, not a translation step)
; Program: apache2 (Apache httpd 2.4.16, Debian 2.4.16-3), x86:LE:64, image base 0x00100000
; No decompiler output was used. Instructions are reproduced exactly as returned by GhidraMCP disassemble_function.

;==============================================================================
; TARGET: ap_rwrite  @ 0x00143360  (exported dynamic symbol; file offset 0x43360)
;==============================================================================
00143360  MOV RAX,qword ptr [RDX + 0x8]
00143364  MOV EAX,dword ptr [RAX + 0x9c]
0014336a  TEST EAX,EAX
0014336c  JNZ 0x00143390
0014336e  MOV RAX,RDX
00143371  PUSH RBX
00143372  MOVSXD RDX,ESI
00143375  MOV RSI,RDI
00143378  MOV RDI,RAX
0014337b  MOV RBX,RDX
0014337e  CALL 0x001419f0
00143383  TEST EAX,EAX
00143385  JNZ 0x001433a0
00143387  MOV EAX,EBX
00143389  POP RBX
0014338a  RET
00143390  MOV EAX,0xffffffff
00143395  RET
001433a0  MOV EAX,0xffffffff
001433a5  POP RBX
001433a6  RET

;==============================================================================
; CLOSURE: FUN_001419f0  @ 0x001419f0  (static helper = buffer_output)
;==============================================================================
001419f0  TEST RDX,RDX
001419f3  JNZ 0x00141a00
001419f5  XOR EAX,EAX
001419f7  RET
00141a00  PUSH R15
00141a02  PUSH R14
00141a04  PUSH R13
00141a06  PUSH R12
00141a08  MOV R12,RSI
00141a0b  PUSH RBP
00141a0c  PUSH RBX
00141a0d  MOV RBX,RDI
00141a10  MOV RBP,RDX
00141a13  SUB RSP,0x8
00141a17  MOV R15,qword ptr [RDI + 0x8]
00141a1b  CALL 0x00141960
00141a20  CMP RAX,qword ptr [RBX + 0x1a8]
00141a27  MOV R13,RAX
00141a2a  MOV R14,qword ptr [RAX + 0x8]
00141a2e  JZ 0x00141a90
00141a30  MOV RDX,qword ptr [R15 + 0x80]
00141a37  MOV RSI,RBP
00141a3a  MOV RDI,R12
00141a3d  CALL 0x00133d80
00141a42  MOV RSI,qword ptr [R14 + 0x8]
00141a46  MOV RDI,qword ptr [RBX + 0x1a8]
00141a4d  LEA RDX,[RSI + 0x8]
00141a51  MOV qword ptr [RAX],RDX
00141a54  MOV RDX,qword ptr [RSI + 0x10]
00141a58  MOV qword ptr [RAX + 0x8],RDX
00141a5c  MOV RDX,qword ptr [RSI + 0x10]
00141a60  MOV qword ptr [RDX],RAX
00141a63  MOV qword ptr [RSI + 0x10],RAX
00141a67  CALL 0x0013fb60
00141a6c  MOV RDI,qword ptr [R14 + 0x8]
00141a70  MOV EBX,EAX
00141a72  CALL 0x001357a0
00141a77  ADD RSP,0x8
00141a7b  MOV EAX,EBX
00141a7d  POP RBX
00141a7e  POP RBP
00141a7f  POP R12
00141a81  POP R13
00141a83  POP R14
00141a85  POP R15
00141a87  RET
00141a90  MOV RDI,qword ptr [R14]
00141a93  TEST RDI,RDI
00141a96  JZ 0x00141ac0
00141a98  MOV RDX,qword ptr [R13 + 0x10]
00141a9c  LEA RSI,[0x13fbc0]
00141aa3  ADD RSP,0x8
00141aa7  POP RBX
00141aa8  MOV R8,RBP
00141aab  MOV RCX,R12
00141aae  POP RBP
00141aaf  POP R12
00141ab1  POP R13
00141ab3  POP R14
00141ab5  POP R15
00141ab7  JMP 0x00135920
00141ac0  MOV RDI,qword ptr [RBX]
00141ac3  MOV RSI,qword ptr [R15 + 0x80]
00141aca  CALL 0x00134bd0
00141acf  MOV RDI,RAX
00141ad2  MOV qword ptr [R14],RAX
00141ad5  JMP 0x00141a98

;==============================================================================
; CLOSURE: FUN_00141960  @ 0x00141960  (static helper = brigade acquisition)
;   Modeled in Rust as APR brigade setup (apr_brigade_create + cleanup reg).
;==============================================================================
00141960  PUSH RBP
00141961  PUSH RBX
00141962  SUB RSP,0x8
00141966  MOV RAX,qword ptr [RDI + 0x1a8]
0014196d  TEST RAX,RAX
00141970  JZ 0x0014198e
00141972  MOV RCX,qword ptr [0x0039fd60]
00141979  CMP RCX,qword ptr [RAX]
0014197c  JNZ 0x00141985
0014197e  JMP 0x001419e4
00141980  CMP qword ptr [RAX],RCX
00141983  JZ 0x001419e4
00141985  MOV RAX,qword ptr [RAX + 0x10]
00141989  TEST RAX,RAX
0014198c  JNZ 0x00141980
0014198e  MOV RBX,RDI
00141991  MOV RDI,qword ptr [RDI]
00141994  MOV ESI,0x10
00141999  CALL 0x00134850
0014199e  MOV RBP,RAX
001419a1  MOV qword ptr [RAX],0x0
001419a8  MOV qword ptr [RAX + 0x8],0x0
001419b0  MOV RAX,qword ptr [RBX + 0x8]
001419b4  MOV RDI,qword ptr [RBX]
001419b7  MOV RSI,qword ptr [RAX + 0x80]
001419be  CALL 0x00134bd0
001419c3  MOV RCX,qword ptr [RBX + 0x8]
001419c7  LEA RDI,[0x17b3ed]
001419ce  MOV qword ptr [RBP + 0x8],RAX
001419d2  MOV RDX,RBX
001419d5  MOV RSI,RBP
001419d8  CALL 0x0013f950
001419dd  MOV RAX,qword ptr [RBX + 0x1a8]
001419e4  ADD RSP,0x8
001419e8  POP RBX
001419e9  POP RBP
001419ea  RET

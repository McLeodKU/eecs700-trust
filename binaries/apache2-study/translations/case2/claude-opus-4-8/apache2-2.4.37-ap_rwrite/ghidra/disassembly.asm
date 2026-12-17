; BugSpray Q2 Case 2 - raw Ghidra MCP disassembly evidence record
; program: apache2 (2.4.37), x86:LE:64:default, image base 0x00100000
; Source: mcp__ghidra__disassemble_function (NO decompiler used)
; ap_rwrite file-offset 0x44430 -> loaded address 0x00144430

; ============================================================
; TARGET: ap_rwrite  @ 0x00144430  (exported dynamic symbol)
; ============================================================
00144430  PUSH RBX
00144431  MOV RAX,qword ptr [RDX + 0x8]
00144435  MOV EAX,dword ptr [RAX + 0x9c]
0014443b  TEST EAX,EAX
0014443d  JNZ 0x00144460
0014443f  MOV RCX,RDI
00144442  MOV EBX,ESI
00144444  MOV RDI,RDX
00144447  MOVSXD RDX,ESI
0014444a  MOV RSI,RCX
0014444d  CALL 0x00142470
00144452  TEST EAX,EAX
00144454  JNZ 0x00144460
00144456  MOV EAX,EBX
00144458  POP RBX
00144459  RET
00144460  MOV EBX,0xffffffff
00144465  JMP 0x00144456

; ============================================================
; CLOSURE: FUN_00142470  @ 0x00142470  (static "buffer_output"; stripped -> FUN_)
;   direct callee of ap_rwrite. Modeled as a faithful stub in Rust.
;   callees: FUN_001423d0, ap_pass_brigade (0x1404d0),
;            apr_brigade_cleanup (0x135e40), apr_brigade_create (0x135a10),
;            apr_brigade_write (0x135ef0), apr_bucket_transient_create (0x1353e0)
; ============================================================
00142470  PUSH R15
00142472  PUSH R14
00142474  PUSH R13
00142476  PUSH R12
00142478  PUSH RBP
00142479  XOR EBP,EBP
0014247b  PUSH RBX
0014247c  SUB RSP,0x8
00142480  TEST RDX,RDX
00142483  JNZ 0x001424a0
00142485  ADD RSP,0x8
00142489  MOV EAX,EBP
0014248b  POP RBX
0014248c  POP RBP
0014248d  POP R12
0014248f  POP R13
00142491  POP R14
00142493  POP R15
00142495  RET
001424a0  MOV R12,RDX
001424a3  MOV R13,RSI
001424a6  MOV RBX,RDI
001424a9  MOV R15,qword ptr [RDI + 0x8]
001424ad  CALL 0x001423d0
001424b2  MOV RBP,RAX
001424b5  MOV R14,qword ptr [RAX + 0x8]
001424b9  CMP qword ptr [RBX + 0x1a8],RAX
001424c0  JNZ 0x001424f0
001424c2  MOV RDI,qword ptr [R14]
001424c5  TEST RDI,RDI
001424c8  JZ 0x00142540
001424ca  MOV RDX,qword ptr [RBP + 0x10]
001424ce  LEA RSI,[0x140530]
001424d5  MOV R8,R12
001424d8  MOV RCX,R13
001424db  ADD RSP,0x8
001424df  POP RBX
001424e0  POP RBP
001424e1  POP R12
001424e3  POP R13
001424e5  POP R14
001424e7  POP R15
001424e9  JMP 0x00135ef0
001424f0  MOV RDX,qword ptr [R15 + 0x80]
001424f7  MOV RSI,R12
001424fa  MOV RDI,R13
001424fd  CALL 0x001353e0
00142502  MOV RSI,qword ptr [R14 + 0x8]
00142506  MOV RDI,qword ptr [RBX + 0x1a8]
0014250d  LEA RDX,[RSI + 0x8]
00142511  MOV qword ptr [RAX],RDX
00142514  MOV RDX,qword ptr [RSI + 0x10]
00142518  MOV qword ptr [RAX + 0x8],RDX
0014251c  MOV RDX,qword ptr [RSI + 0x10]
00142520  MOV qword ptr [RDX],RAX
00142523  MOV qword ptr [RSI + 0x10],RAX
00142527  CALL 0x001404d0
0014252c  MOV RDI,qword ptr [R14 + 0x8]
00142530  MOV EBP,EAX
00142532  CALL 0x00135e40
00142537  JMP 0x00142485
00142540  MOV RDI,qword ptr [RBX]
00142543  MOV RSI,qword ptr [R15 + 0x80]
0014254a  CALL 0x00135a10
0014254f  MOV RDI,RAX
00142552  MOV qword ptr [R14],RAX
00142555  JMP 0x001424ca

; ============================================================
; SUPPORTING (second-order, inside buffer_output's stub; read as evidence
;   only, not independently recompiled): FUN_001423d0 @ 0x001423d0
;   gets-or-creates the per-request output filter/brigade context.
; ============================================================
001423d0  MOV RAX,qword ptr [RDI + 0x1a8]
001423d7  TEST RAX,RAX
001423da  JZ 0x001423fe
001423dc  MOV RCX,qword ptr [0x001a9080]
001423e3  CMP RCX,qword ptr [RAX]
001423e6  JNZ 0x001423f5
001423e8  JMP 0x00142461
001423f0  CMP qword ptr [RAX],RCX
001423f3  JZ 0x00142460
001423f5  MOV RAX,qword ptr [RAX + 0x10]
001423f9  TEST RAX,RAX
001423fc  JNZ 0x001423f0
001423fe  PUSH RBP
001423ff  MOV ESI,0x10
00142404  PUSH RBX
00142405  MOV RBX,RDI
00142408  SUB RSP,0x8
0014240c  MOV RDI,qword ptr [RDI]
0014240f  CALL 0x00135850
00142414  PXOR XMM0,XMM0
00142418  MOV RBP,RAX
0014241b  MOVUPS xmmword ptr [RAX],XMM0
0014241e  MOV RAX,qword ptr [RBX + 0x8]
00142422  MOV RDI,qword ptr [RBX]
00142425  MOV RSI,qword ptr [RAX + 0x80]
0014242c  CALL 0x00135a10
00142431  MOV RCX,qword ptr [RBX + 0x8]
00142435  MOV RDX,RBX
00142438  MOV RSI,RBP
0014243b  MOV qword ptr [RBP + 0x8],RAX
0014243f  LEA RDI,[0x181275]
00142446  CALL 0x001402e0
0014244b  MOV RAX,qword ptr [RBX + 0x1a8]
00142452  ADD RSP,0x8
00142456  POP RBX
00142457  POP RBP
00142458  RET
00142460  RET
00142461  RET

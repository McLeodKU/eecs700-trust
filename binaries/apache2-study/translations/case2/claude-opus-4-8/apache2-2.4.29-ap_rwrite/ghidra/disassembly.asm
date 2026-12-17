; BugSpray Q2 Case 2 - raw Ghidra disassembly evidence (no decompiler used)
; Program: apache2 (2.4.29)  base=0x00100000  x86:LE:64:default
; Target: ap_rwrite @ 0x00142a80 ; closure: FUN_00140d00 (buffer_output),
;         FUN_00140c60 (insert_old_write_filter helper)
; Output of mcp__ghidra__disassemble_function, verbatim.

==== ap_rwrite  @ 0x00142a80  (size 49)  [target] ====
00142a80  PUSH RBX
00142a81  MOV RAX,qword ptr [RDX + 0x8]
00142a85  MOV EAX,dword ptr [RAX + 0x9c]
00142a8b  TEST EAX,EAX
00142a8d  JNZ 0x00142ab0
00142a8f  MOV RCX,RDI
00142a92  MOV EBX,ESI
00142a94  MOV RDI,RDX
00142a97  MOVSXD RDX,ESI
00142a9a  MOV RSI,RCX
00142a9d  CALL 0x00140d00
00142aa2  TEST EAX,EAX
00142aa4  JNZ 0x00142ab0
00142aa6  MOV EAX,EBX
00142aa8  POP RBX
00142aa9  RET
00142ab0  MOV EBX,0xffffffff
00142ab5  JMP 0x00142aa6

==== FUN_00140d00  @ 0x00140d00  (size 218)  [closure: buffer_output] ====
00140d00  PUSH R15
00140d02  PUSH R14
00140d04  PUSH R13
00140d06  PUSH R12
00140d08  PUSH RBP
00140d09  PUSH RBX
00140d0a  XOR EBP,EBP
00140d0c  SUB RSP,0x8
00140d10  TEST RDX,RDX
00140d13  JNZ 0x00140d30
00140d15  ADD RSP,0x8
00140d19  MOV EAX,EBP
00140d1b  POP RBX
00140d1c  POP RBP
00140d1d  POP R12
00140d1f  POP R13
00140d21  POP R14
00140d23  POP R15
00140d25  RET
00140d30  MOV RBX,RDI
00140d33  MOV RBP,RDX
00140d36  MOV R12,RSI
00140d39  MOV R15,qword ptr [RDI + 0x8]
00140d3d  CALL 0x00140c60
00140d42  CMP qword ptr [RBX + 0x1a8],RAX
00140d49  MOV R13,RAX
00140d4c  MOV R14,qword ptr [RAX + 0x8]
00140d50  JNZ 0x00140d80
00140d52  MOV RDI,qword ptr [R14]
00140d55  TEST RDI,RDI
00140d58  JZ 0x00140dd0
00140d5a  MOV RDX,qword ptr [R13 + 0x10]
00140d5e  LEA RSI,[0x13eec0]
00140d65  ADD RSP,0x8
00140d69  POP RBX
00140d6a  MOV R8,RBP
00140d6d  MOV RCX,R12
00140d70  POP RBP
00140d71  POP R12
00140d73  POP R13
00140d75  POP R14
00140d77  POP R15
00140d79  JMP 0x00134880
00140d80  MOV RDX,qword ptr [R15 + 0x80]
00140d87  MOV RSI,RBP
00140d8a  MOV RDI,R12
00140d8d  CALL 0x00133e20
00140d92  MOV RSI,qword ptr [R14 + 0x8]
00140d96  MOV RDI,qword ptr [RBX + 0x1a8]
00140d9d  LEA RDX,[RSI + 0x8]
00140da1  MOV qword ptr [RAX],RDX
00140da4  MOV RDX,qword ptr [RSI + 0x10]
00140da8  MOV qword ptr [RAX + 0x8],RDX
00140dac  MOV RDX,qword ptr [RSI + 0x10]
00140db0  MOV qword ptr [RDX],RAX
00140db3  MOV qword ptr [RSI + 0x10],RAX
00140db7  CALL 0x0013ee70
00140dbc  MOV RDI,qword ptr [R14 + 0x8]
00140dc0  MOV EBP,EAX
00140dc2  CALL 0x001347e0
00140dc7  JMP 0x00140d15
00140dd0  MOV RDI,qword ptr [RBX]
00140dd3  MOV RSI,qword ptr [R15 + 0x80]
00140dda  CALL 0x00134410
00140ddf  MOV RDI,RAX
00140de2  MOV qword ptr [R14],RAX
00140de5  JMP 0x00140d5a

==== FUN_00140c60  @ 0x00140c60  (size 135)  [closure: insert_old_write_filter] ====
00140c60  MOV RAX,qword ptr [RDI + 0x1a8]
00140c67  TEST RAX,RAX
00140c6a  JZ 0x00140c8e
00140c6c  MOV RCX,qword ptr [0x003a3fc0]
00140c73  CMP RCX,qword ptr [RAX]
00140c76  JNZ 0x00140c85
00140c78  JMP 0x00140cf8
00140c80  CMP qword ptr [RAX],RCX
00140c83  JZ 0x00140cf0
00140c85  MOV RAX,qword ptr [RAX + 0x10]
00140c89  TEST RAX,RAX
00140c8c  JNZ 0x00140c80
00140c8e  PUSH RBP
00140c8f  PUSH RBX
00140c90  MOV RBX,RDI
00140c93  MOV ESI,0x10
00140c98  SUB RSP,0x8
00140c9c  MOV RDI,qword ptr [RDI]
00140c9f  CALL 0x00134260
00140ca4  PXOR XMM0,XMM0
00140ca8  MOV RBP,RAX
00140cab  MOVUPS xmmword ptr [RAX],XMM0
00140cae  MOV RAX,qword ptr [RBX + 0x8]
00140cb2  MOV RDI,qword ptr [RBX]
00140cb5  MOV RSI,qword ptr [RAX + 0x80]
00140cbc  CALL 0x00134410
00140cc1  MOV RCX,qword ptr [RBX + 0x8]
00140cc5  LEA RDI,[0x17e04d]
00140ccc  MOV qword ptr [RBP + 0x8],RAX
00140cd0  MOV RDX,RBX
00140cd3  MOV RSI,RBP
00140cd6  CALL 0x0013ec60
00140cdb  MOV RAX,qword ptr [RBX + 0x1a8]
00140ce2  ADD RSP,0x8
00140ce6  POP RBX
00140ce7  POP RBP
00140ce8  RET
00140cf0  RET
00140cf8  RET

; ---- Referenced data / imports (non-decompiler views) ----
; 0x0017e04d : C string "OLD_WRITE" (filter name, read via read_memory)
; 0x003a3fc0 : global pointer -> ap_old_write filter registration (frec)
; 0x0013eec0 : ap_filter_flush          (flush callback for apr_brigade_write)
; 0x0013ec60 : ap_add_output_filter
; 0x00134880 : apr_brigade_write         (PLT thunk, external)
; 0x00133e20 : apr_bucket_transient_create (PLT thunk, external)
; 0x0013ee70 : ap_pass_brigade
; 0x001347e0 : apr_brigade_cleanup       (PLT thunk, external)
; 0x00134410 : apr_brigade_create        (PLT thunk, external)
; 0x00134260 : apr_palloc                (PLT thunk, external)

; Raw disassembly from Ghidra MCP (disassemble_function), apache2 2.4.9 amd64.
; No decompiler output was used. Instructions reproduced exactly as returned.

=== FUNCTION ap_rwrite @ 001425d0 (target) ===
001425d0  MOV RAX,qword ptr [RDX + 0x8]
001425d4  MOV RCX,RDI
001425d7  MOV RDI,RDX
001425da  MOV EAX,dword ptr [RAX + 0x9c]
001425e0  TEST EAX,EAX
001425e2  JNZ 0x00142600
001425e4  PUSH RBX
001425e5  MOVSXD RDX,ESI
001425e8  MOV EBX,ESI
001425ea  MOV RSI,RCX
001425ed  CALL 0x00140f60
001425f2  TEST EAX,EAX
001425f4  JNZ 0x00142610
001425f6  MOV EAX,EBX
001425f8  POP RBX
001425f9  RET
00142600  MOV EAX,0xffffffff
00142605  RET
00142610  MOV EAX,0xffffffff
00142615  POP RBX
00142616  RET

=== FUNCTION buffer_output @ 00140f60 (closure) ===
00140f60  PUSH R15
00140f62  XOR EAX,EAX
00140f64  PUSH R14
00140f66  PUSH R13
00140f68  PUSH R12
00140f6a  PUSH RBP
00140f6b  MOV RBP,RDX
00140f6e  PUSH RBX
00140f6f  MOV RBX,RDI
00140f72  SUB RSP,0x8
00140f76  TEST RDX,RDX
00140f79  MOV R13,qword ptr [RDI + 0x8]
00140f7d  JNZ 0x00140f90
00140f7f  ADD RSP,0x8
00140f83  POP RBX
00140f84  POP RBP
00140f85  POP R12
00140f87  POP R13
00140f89  POP R14
00140f8b  POP R15
00140f8d  RET
00140f90  MOV R12,RSI
00140f93  CALL 0x00140ed0
00140f98  MOV R15,qword ptr [RBX + 0x1a8]
00140f9f  MOV R14,qword ptr [RAX + 0x8]
00140fa3  CMP R15,RAX
00140fa6  JZ 0x00141000
00140fa8  MOV RDX,qword ptr [R13 + 0x80]
00140faf  MOV RSI,RBP
00140fb2  MOV RDI,R12
00140fb5  CALL 0x00133510
00140fba  MOV RSI,qword ptr [R14 + 0x8]
00140fbe  MOV RDI,qword ptr [RBX + 0x1a8]
00140fc5  LEA RDX,[RSI + 0x8]
00140fc9  MOV qword ptr [RAX],RDX
00140fcc  MOV RDX,qword ptr [RSI + 0x10]
00140fd0  MOV qword ptr [RAX + 0x8],RDX
00140fd4  MOV RDX,qword ptr [RSI + 0x10]
00140fd8  MOV qword ptr [RDX],RAX
00140fdb  MOV qword ptr [RSI + 0x10],RAX
00140fdf  CALL 0x0013f390
00140fe4  MOV RDI,qword ptr [R14 + 0x8]
00140fe8  MOV EBX,EAX
00140fea  CALL 0x00134f30
00140fef  ADD RSP,0x8
00140ff3  MOV EAX,EBX
00140ff5  POP RBX
00140ff6  POP RBP
00140ff7  POP R12
00140ff9  POP R13
00140ffb  POP R14
00140ffd  POP R15
00140fff  RET
00141000  MOV RDI,qword ptr [R14]
00141003  TEST RDI,RDI
00141006  JZ 0x00141030
00141008  MOV RDX,qword ptr [R15 + 0x10]
0014100c  LEA RSI,[0x13f3f0]
00141013  ADD RSP,0x8
00141017  POP RBX
00141018  MOV R8,RBP
0014101b  MOV RCX,R12
0014101e  POP RBP
0014101f  POP R12
00141021  POP R13
00141023  POP R14
00141025  POP R15
00141027  JMP 0x001350b0
00141030  MOV RDI,qword ptr [RBX]
00141033  MOV RSI,qword ptr [R13 + 0x80]
0014103a  CALL 0x00134360
0014103f  MOV RDI,RAX
00141042  MOV qword ptr [R14],RAX
00141045  JMP 0x00141008

=== FUNCTION insert_old_write_filter @ 00140ed0 (closure) ===
00140ed0  PUSH RBP
00140ed1  PUSH RBX
00140ed2  MOV RBX,RDI
00140ed5  SUB RSP,0x8
00140ed9  MOV RAX,qword ptr [RDI + 0x1a8]
00140ee0  TEST RAX,RAX
00140ee3  JZ 0x00140f06
00140ee5  MOV RCX,qword ptr [0x0039bb40]
00140eec  CMP qword ptr [RAX],RCX
00140eef  JNZ 0x00140efd
00140ef1  JMP 0x00140f59
00140ef8  CMP qword ptr [RAX],RCX
00140efb  JZ 0x00140f59
00140efd  MOV RAX,qword ptr [RAX + 0x10]
00140f01  TEST RAX,RAX
00140f04  JNZ 0x00140ef8
00140f06  MOV RDI,qword ptr [RBX]
00140f09  MOV ESI,0x10
00140f0e  CALL 0x00133fe0
00140f13  MOV RBP,RAX
00140f16  MOV qword ptr [RAX],0x0
00140f1d  MOV qword ptr [RAX + 0x8],0x0
00140f25  MOV RAX,qword ptr [RBX + 0x8]
00140f29  MOV RDI,qword ptr [RBX]
00140f2c  MOV RSI,qword ptr [RAX + 0x80]
00140f33  CALL 0x00134360
00140f38  MOV RCX,qword ptr [RBX + 0x8]
00140f3c  LEA RDI,[0x17888d]
00140f43  MOV qword ptr [RBP + 0x8],RAX
00140f47  MOV RDX,RBX
00140f4a  MOV RSI,RBP
00140f4d  CALL 0x0013f1a0
00140f52  MOV RAX,qword ptr [RBX + 0x1a8]
00140f59  ADD RSP,0x8
00140f5d  POP RBX
00140f5e  POP RBP
00140f5f  RET

=== CLOSURE CALLEES NOT DISASSEMBLED (library/core APR+httpd, modeled as Rust stubs) ===
; These are well-known APR/httpd framework functions reached by CALL from the
; functions above. Per task scope they are modeled with Rust equivalents/stubs
; and were intentionally NOT disassembled or decompiled.
; address    name                          referenced from
; 00133fe0   apr_pcalloc                   insert_old_write_filter (CALL 0x00133fe0)
; 00134360   apr_brigade_create            insert_old_write_filter, buffer_output (CALL 0x00134360)
; 00133510   apr_bucket_transient_create   buffer_output (CALL 0x00133510)
; 001350b0   apr_brigade_write             buffer_output (JMP 0x001350b0, tail call)
; 00134f30   apr_brigade_cleanup           buffer_output (CALL 0x00134f30)
; 0013f390   ap_pass_brigade               buffer_output (CALL 0x0013f390)
; 0013f1a0   ap_add_output_filter          insert_old_write_filter (CALL 0x0013f1a0)
; 0013f3f0   ap_filter_flush               buffer_output (LEA RSI,[0x13f3f0], passed as flush callback)
; data 0039bb40  ap_old_write_func (ap_filter_rec_t* global), read by insert_old_write_filter
; data 0017888d  "OLD_WRITE" (filter name string), passed to ap_add_output_filter

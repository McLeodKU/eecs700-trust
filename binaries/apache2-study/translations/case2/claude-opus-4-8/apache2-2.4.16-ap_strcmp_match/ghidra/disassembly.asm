; Raw disassembly as returned by Ghidra MCP (disassemble_function)
; Program: apache2  (/binaries/apache2-study/build/2.4.16/rootfs/usr/sbin/apache2)
; Function: ap_strcmp_match
; Entry: 00139c70  Body: 00139c70 - 00139d7d  Size: 245 bytes
; Architecture: x86:LE:64  (x86-64, little-endian)
; No decompiler output was used. Instruction-level listing only.

00139c70  PUSH    RBP
00139c71  PUSH    RBX
00139c72  SUB     RSP, 0x8
00139c76  MOVZX   ECX, byte ptr [RSI]
00139c79  TEST    CL, CL
00139c7b  JZ      0x00139d73
00139c81  MOVZX   EAX, byte ptr [RDI]
00139c84  TEST    AL, AL
00139c86  JZ      0x00139cf8
00139c88  CMP     CL, 0x2a
00139c8b  JZ      0x00139d77
00139c91  CMP     AL, CL
00139c93  JZ      0x00139c9e
00139c95  CMP     CL, 0x3f
00139c98  JNZ     0x00139d4b
00139c9e  XOR     R8D, R8D
00139ca1  XOR     EAX, EAX
00139ca3  NOP     dword ptr [RAX + RAX*0x1]
00139ca8  MOVZX   ECX, byte ptr [RSI + R8*0x1 + 0x1]
00139cae  ADD     EAX, 0x1
00139cb1  TEST    CL, CL
00139cb3  JZ      0x00139d60
00139cb9  MOVZX   R9D, byte ptr [RDI + R8*0x1 + 0x1]
00139cbf  TEST    R9B, R9B
00139cc2  JNZ     0x00139d30
00139cc4  CMP     CL, 0x2a
00139cc7  JNZ     0x00139cff
00139cc9  MOVSXD  RDX, EAX
00139ccc  LEA     RAX, [RSI + RDX*0x1 + 0x1]
00139cd1  MOV     RBP, RAX
00139cd4  LEA     RAX, [RAX + 0x1]
00139cd8  MOVZX   ECX, byte ptr [RAX + -0x1]
00139cdc  CMP     CL, 0x2a
00139cdf  JZ      0x00139cd1
00139ce1  XOR     EAX, EAX
00139ce3  TEST    CL, CL
00139ce5  LEA     RBX, [RDI + RDX*0x1]
00139ce9  JNZ     0x00139d24
00139ceb  ADD     RSP, 0x8
00139cef  POP     RBX
00139cf0  POP     RBP
00139cf1  RET
00139cf8  XOR     EAX, EAX
00139cfa  CMP     CL, 0x2a
00139cfd  JZ      0x00139cc9
00139cff  ADD     RSP, 0x8
00139d03  MOV     EAX, 0xffffffff
00139d08  POP     RBX
00139d09  POP     RBP
00139d0a  RET
00139d10  MOV     RDI, RBX
00139d13  MOV     RSI, RBP
00139d16  ADD     RBX, 0x1
00139d1a  CALL    0x00139c70
00139d1f  CMP     EAX, 0x1
00139d22  JNZ     0x00139ceb
00139d24  CMP     byte ptr [RBX], 0x0
00139d27  JNZ     0x00139d10
00139d29  JMP     0x00139cff
00139d30  CMP     CL, 0x2a
00139d33  JZ      0x00139cc9
00139d35  ADD     R8, 0x1
00139d39  CMP     CL, R9B
00139d3c  JZ      0x00139ca8
00139d42  CMP     CL, 0x3f
00139d45  JZ      0x00139ca8
00139d4b  ADD     RSP, 0x8
00139d4f  MOV     EAX, 0x1
00139d54  POP     RBX
00139d55  POP     RBP
00139d56  RET
00139d60  CDQE
00139d62  CMP     byte ptr [RDI + RAX*0x1], 0x0
00139d66  SETNZ   AL
00139d69  ADD     RSP, 0x8
00139d6d  MOVZX   EAX, AL
00139d70  POP     RBX
00139d71  POP     RBP
00139d72  RET
00139d73  XOR     EAX, EAX
00139d75  JMP     0x00139d62
00139d77  XOR     EAX, EAX
00139d79  JMP     0x00139cc9

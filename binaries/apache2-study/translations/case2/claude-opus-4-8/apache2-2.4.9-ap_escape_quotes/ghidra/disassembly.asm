; Raw disassembly as returned by Ghidra MCP (disassemble_function), apache2 2.4.9 amd64.
; No decompiler output was used. Evidence record only.
;
; ============================================================
; TARGET: ap_escape_quotes  @ 0013b9a0  (size 199 bytes)
;   image base 0x100000; file offset 0x3b9a0 (exported dynamic symbol)
; ============================================================
0013b9a0  PUSH RBX
0013b9a1  MOVZX EDX,byte ptr [RSI]
0013b9a4  MOV RBX,RSI
0013b9a7  TEST DL,DL
0013b9a9  JZ 0x0013ba78
0013b9af  MOV RAX,RSI
0013b9b2  XOR ECX,ECX
0013b9b4  JMP 0x0013b9d7
0013b9c0  CMP DL,0x5c
0013b9c3  JZ 0x0013b9f0
0013b9c5  MOVZX EDX,byte ptr [RAX + 0x1]
0013b9c9  MOV ECX,ESI
0013b9cb  ADD RAX,0x1
0013b9cf  TEST DL,DL
0013b9d1  JZ 0x0013ba82
0013b9d7  CMP DL,0x22
0013b9da  LEA ESI,[RCX + 0x1]
0013b9dd  JNZ 0x0013b9c0
0013b9df  ADD ECX,0x2
0013b9e2  MOVZX EDX,byte ptr [RAX + 0x1]
0013b9e6  JMP 0x0013b9cb
0013b9f0  CMP byte ptr [RAX + 0x1],0x0
0013b9f4  JNZ 0x0013ba68
0013b9f6  ADD ESI,0x1
0013b9f9  MOVSXD RSI,ESI
0013b9fc  CALL 0x00133fe0
0013ba01  MOV RCX,RAX
0013ba04  MOVZX EDX,byte ptr [RBX]
0013ba07  TEST DL,DL
0013ba09  JZ 0x0013ba19
0013ba0b  CMP DL,0x5c
0013ba0e  JZ 0x0013ba30
0013ba10  CMP DL,0x22
0013ba13  JZ 0x0013ba20
0013ba15  TEST DL,DL
0013ba17  JNZ 0x0013ba55
0013ba19  MOV byte ptr [RCX],0x0
0013ba1c  POP RBX
0013ba1d  RET
0013ba20  MOV byte ptr [RCX],0x5c
0013ba23  ADD RCX,0x1
0013ba27  MOVZX EDX,byte ptr [RBX]
0013ba2a  JMP 0x0013ba15
0013ba30  CMP byte ptr [RBX + 0x1],0x0
0013ba34  JZ 0x0013ba50
0013ba36  MOV byte ptr [RCX],0x5c
0013ba39  MOVZX EDX,byte ptr [RBX + 0x1]
0013ba3d  ADD RCX,0x2
0013ba41  ADD RBX,0x2
0013ba45  MOV byte ptr [RCX + -0x1],DL
0013ba48  MOVZX EDX,byte ptr [RBX]
0013ba4b  JMP 0x0013ba10
0013ba50  MOV EDX,0x5c
0013ba55  MOV byte ptr [RCX],DL
0013ba57  ADD RBX,0x1
0013ba5b  ADD RCX,0x1
0013ba5f  JMP 0x0013ba04
0013ba68  MOVZX EDX,byte ptr [RAX + 0x2]
0013ba6c  ADD ECX,0x2
0013ba6f  ADD RAX,0x1
0013ba73  JMP 0x0013b9cb
0013ba78  MOV ESI,0x1
0013ba7d  JMP 0x0013b9fc
0013ba82  MOV ESI,ECX
0013ba84  JMP 0x0013b9f6

; ============================================================
; CLOSURE: apr_palloc  @ 00133fe0  (thunk, 6 bytes)
;   PLT/GOT thunk to external libapr apr_palloc; modeled in Rust.
; ============================================================
00133fe0  JMP qword ptr [0x00396ef8]

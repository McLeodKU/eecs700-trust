; Raw disassembly as returned by Ghidra MCP (disassemble_function).
; No decompiler output was used. Instructions are verbatim from the tool.
;
; ============================================================
; TARGET: ap_escape_quotes  @ 0013bef0  (file offset 0x3bef0)
; size: 222 bytes
; ============================================================
0013bef0 PUSH RBX
0013bef1 MOVZX EAX,byte ptr [RSI]
0013bef4 MOV RBX,RSI
0013bef7 TEST AL,AL
0013bef9 JZ 0x0013bfd0
0013beff MOV RDX,RSI
0013bf02 XOR ECX,ECX
0013bf04 JMP 0x0013bf26
0013bf10 CMP AL,0x5c
0013bf12 JZ 0x0013bf40
0013bf14 MOVZX EAX,byte ptr [RDX + 0x1]
0013bf18 MOV ECX,ESI
0013bf1a ADD RDX,0x1
0013bf1e TEST AL,AL
0013bf20 JZ 0x0013bfda
0013bf26 CMP AL,0x22
0013bf28 LEA ESI,[RCX + 0x1]
0013bf2b JNZ 0x0013bf10
0013bf2d ADD ECX,0x2
0013bf30 MOVZX EAX,byte ptr [RDX + 0x1]
0013bf34 JMP 0x0013bf1a
0013bf40 CMP byte ptr [RDX + 0x1],0x0
0013bf44 JNZ 0x0013bfc0
0013bf46 ADD ESI,0x1
0013bf49 MOVSXD RSI,ESI
0013bf4c CALL 0x00134850
0013bf51 MOV RCX,RAX
0013bf54 MOVZX EDX,byte ptr [RBX]
0013bf57 TEST DL,DL
0013bf59 JZ 0x0013bfe9
0013bf5f CMP DL,0x5c
0013bf62 JZ 0x0013bf80
0013bf64 CMP DL,0x22
0013bf67 JNZ 0x0013bf86
0013bf69 MOV byte ptr [RCX],0x5c
0013bf6c MOVZX EDX,byte ptr [RBX]
0013bf6f LEA RSI,[RCX + 0x1]
0013bf73 MOV RDI,RBX
0013bf76 TEST DL,DL
0013bf78 JNZ 0x0013bfe1
0013bf7a MOV byte ptr [RSI],0x0
0013bf7d POP RBX
0013bf7e RET
0013bf80 CMP byte ptr [RBX + 0x1],0x0
0013bf84 JNZ 0x0013bf98
0013bf86 MOV byte ptr [RCX],DL
0013bf88 ADD RBX,0x1
0013bf8c ADD RCX,0x1
0013bf90 JMP 0x0013bf54
0013bf98 MOV byte ptr [RCX],0x5c
0013bf9b MOVZX EDX,byte ptr [RBX + 0x1]
0013bf9f LEA RSI,[RCX + 0x2]
0013bfa3 LEA RDI,[RBX + 0x2]
0013bfa7 MOV byte ptr [RCX + 0x1],DL
0013bfaa MOVZX EDX,byte ptr [RBX + 0x2]
0013bfae CMP DL,0x22
0013bfb1 JNZ 0x0013bf76
0013bfb3 MOV RCX,RSI
0013bfb6 MOV RBX,RDI
0013bfb9 JMP 0x0013bf69
0013bfc0 MOVZX EAX,byte ptr [RDX + 0x2]
0013bfc4 ADD ECX,0x2
0013bfc7 ADD RDX,0x1
0013bfcb JMP 0x0013bf1a
0013bfd0 MOV ESI,0x1
0013bfd5 JMP 0x0013bf4c
0013bfda MOV ESI,ECX
0013bfdc JMP 0x0013bf46
0013bfe1 MOV RBX,RDI
0013bfe4 MOV RCX,RSI
0013bfe7 JMP 0x0013bf86
0013bfe9 MOV RSI,RCX
0013bfec JMP 0x0013bf7a

; ============================================================
; CLOSURE: apr_palloc (thunk) @ 00134850
; PLT-style indirect jump through GOT slot 0x0039af78 to the
; external APR symbol apr_palloc (real body at 003a3960, outside
; this module's code; modeled as a Rust stub, not reconstructed).
; ============================================================
00134850 JMP qword ptr [0x0039af78]

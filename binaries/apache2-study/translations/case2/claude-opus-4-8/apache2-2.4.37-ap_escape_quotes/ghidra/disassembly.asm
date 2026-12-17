; BugSpray Q2 Case 2 - raw Ghidra disassembly evidence (no decompiler used)
; Program: apache2 (Apache httpd 2.4.37, amd64 PIE, image base 0x00100000)
; Source: Ghidra MCP disassemble_function (machine-level view only)
;
; =====================================================================
; TARGET: ap_escape_quotes  @ 0x0013c5b0  (file offset 0x3c5b0)
;   prototype (recovered from ABI/usage): char *ap_escape_quotes(apr_pool_t *p /*RDI*/, const char *src /*RSI*/)
; =====================================================================
0013c5b0 PUSH RBX
0013c5b1 MOVZX EAX,byte ptr [RSI]
0013c5b4 MOV RBX,RSI
0013c5b7 TEST AL,AL
0013c5b9 JZ 0x0013c6ad
0013c5bf MOV RDX,RSI
0013c5c2 XOR ECX,ECX
0013c5c4 NOP dword ptr [RAX]
0013c5c8 LEA R9D,[RCX + 0x1]
0013c5cc MOVZX R8D,byte ptr [RDX + 0x1]
0013c5d1 LEA RSI,[RDX + 0x1]
0013c5d5 CMP AL,0x22
0013c5d7 JZ 0x0013c670
0013c5dd CMP AL,0x5c
0013c5df JNZ 0x0013c690
0013c5e5 TEST R8B,R8B
0013c5e8 JNZ 0x0013c6a0
0013c5ee LEA ESI,[R9 + 0x1]
0013c5f2 MOVSXD RSI,ESI
0013c5f5 CALL 0x00135850
0013c5fa MOVZX EDX,byte ptr [RBX]
0013c5fd MOV RCX,RAX
0013c600 TEST DL,DL
0013c602 JZ 0x0013c620
0013c604 CMP DL,0x5c
0013c607 JNZ 0x0013c630
0013c609 CMP byte ptr [RBX + 0x1],0x0
0013c60d JNZ 0x0013c650
0013c60f ADD RBX,0x1
0013c613 MOV byte ptr [RCX],DL
0013c615 ADD RCX,0x1
0013c619 MOVZX EDX,byte ptr [RBX]
0013c61c TEST DL,DL
0013c61e JNZ 0x0013c604
0013c620 MOV RSI,RCX
0013c623 MOV byte ptr [RSI],0x0
0013c626 POP RBX
0013c627 RET
0013c630 CMP DL,0x22
0013c633 JNZ 0x0013c60f
0013c635 MOV byte ptr [RCX],0x5c
0013c638 MOVZX EDX,byte ptr [RBX]
0013c63b LEA RSI,[RCX + 0x1]
0013c63f TEST DL,DL
0013c641 JNZ 0x0013c6c2
0013c643 MOV byte ptr [RSI],0x0
0013c646 POP RBX
0013c647 RET
0013c650 MOV byte ptr [RCX],0x5c
0013c653 MOVZX EDX,byte ptr [RBX + 0x1]
0013c657 LEA RDI,[RBX + 0x2]
0013c65b LEA RSI,[RCX + 0x2]
0013c65f MOV byte ptr [RCX + 0x1],DL
0013c662 MOVZX EDX,byte ptr [RBX + 0x2]
0013c666 CMP DL,0x22
0013c669 JZ 0x0013c6b7
0013c66b MOV RBX,RDI
0013c66e JMP 0x0013c63f
0013c670 ADD ECX,0x2
0013c673 MOV EAX,R8D
0013c676 MOV RDX,RSI
0013c679 TEST AL,AL
0013c67b JNZ 0x0013c5c8
0013c681 MOV R9D,ECX
0013c684 JMP 0x0013c5ee
0013c690 MOV EAX,R8D
0013c693 MOV ECX,R9D
0013c696 JMP 0x0013c676
0013c6a0 ADD ECX,0x2
0013c6a3 MOVZX EAX,byte ptr [RDX + 0x2]
0013c6a7 LEA RSI,[RDX + 0x2]
0013c6ab JMP 0x0013c676
0013c6ad MOV ESI,0x1
0013c6b2 JMP 0x0013c5f5
0013c6b7 MOV RCX,RSI
0013c6ba MOV RBX,RDI
0013c6bd JMP 0x0013c635
0013c6c2 MOV RCX,RSI
0013c6c5 JMP 0x0013c60f

; =====================================================================
; CLOSURE: apr_palloc  @ 0x00135850  (PLT/thunk -> imported libapr-1 apr_palloc)
;   library allocator (not application-defined); modeled in Rust, not recompiled.
; =====================================================================
00135850 JMP qword ptr [0x001a4950]   ; -> GOT entry for apr_palloc (external, libapr-1.so.0)

; Raw disassembly as returned by Ghidra MCP (disassemble_function), unmodified.
; Program: apache2 (2.4.43), x86:LE:64, image base 0x00100000.
; No decompiler output was used to produce this file or the translation.

; =====================================================================
; TARGET: ap_escape_quotes @ 0x0013c740  (file offset 0x3c740)
; =====================================================================
0013c740  PUSH RBX
0013c741  MOVZX EAX,byte ptr [RSI]
0013c744  MOV RBX,RSI
0013c747  TEST AL,AL
0013c749  JZ 0x0013c83d
0013c74f  MOV RDX,RSI
0013c752  XOR ECX,ECX
0013c754  NOP dword ptr [RAX]
0013c758  MOVZX ESI,byte ptr [RDX + 0x1]
0013c75c  LEA R8D,[RCX + 0x1]
0013c760  LEA R9,[RDX + 0x1]
0013c764  CMP AL,0x22
0013c766  JZ 0x0013c808
0013c76c  CMP AL,0x5c
0013c76e  JNZ 0x0013c820
0013c774  TEST SIL,SIL
0013c777  JNZ 0x0013c830
0013c77d  LEA ESI,[R8 + 0x1]
0013c781  MOVSXD RSI,ESI
0013c784  CALL 0x00135870
0013c789  MOVZX EDX,byte ptr [RBX]
0013c78c  MOV RCX,RAX
0013c78f  TEST DL,DL
0013c791  JZ 0x0013c7af
0013c793  CMP DL,0x5c
0013c796  JNZ 0x0013c7c0
0013c798  CMP byte ptr [RBX + 0x1],0x0
0013c79c  JNZ 0x0013c7e0
0013c79e  ADD RBX,0x1
0013c7a2  MOV byte ptr [RCX],DL
0013c7a4  ADD RCX,0x1
0013c7a8  MOVZX EDX,byte ptr [RBX]
0013c7ab  TEST DL,DL
0013c7ad  JNZ 0x0013c793
0013c7af  MOV RSI,RCX
0013c7b2  MOV byte ptr [RSI],0x0
0013c7b5  POP RBX
0013c7b6  RET
0013c7c0  CMP DL,0x22
0013c7c3  JNZ 0x0013c79e
0013c7c5  MOV byte ptr [RCX],0x5c
0013c7c8  MOVZX EDX,byte ptr [RBX]
0013c7cb  LEA RSI,[RCX + 0x1]
0013c7cf  MOV RDI,RBX
0013c7d2  TEST DL,DL
0013c7d4  JNZ 0x0013c847
0013c7d6  MOV byte ptr [RSI],0x0
0013c7d9  POP RBX
0013c7da  RET
0013c7e0  MOV byte ptr [RCX],0x5c
0013c7e3  MOVZX EDX,byte ptr [RBX + 0x1]
0013c7e7  LEA RDI,[RBX + 0x2]
0013c7eb  LEA RSI,[RCX + 0x2]
0013c7ef  MOV byte ptr [RCX + 0x1],DL
0013c7f2  MOVZX EDX,byte ptr [RBX + 0x2]
0013c7f6  CMP DL,0x22
0013c7f9  JNZ 0x0013c7d2
0013c7fb  MOV RCX,RSI
0013c7fe  MOV RBX,RDI
0013c801  JMP 0x0013c7c5
0013c808  ADD ECX,0x2
0013c80b  MOV RDX,R9
0013c80e  MOV EAX,ESI
0013c810  TEST AL,AL
0013c812  JNZ 0x0013c758
0013c818  MOV R8D,ECX
0013c81b  JMP 0x0013c77d
0013c820  MOV RDX,R9
0013c823  MOV EAX,ESI
0013c825  MOV ECX,R8D
0013c828  JMP 0x0013c810
0013c830  MOVZX EAX,byte ptr [RDX + 0x2]
0013c834  ADD ECX,0x2
0013c837  ADD RDX,0x2
0013c83b  JMP 0x0013c810
0013c83d  MOV ESI,0x1
0013c842  JMP 0x0013c784
0013c847  MOV RCX,RSI
0013c84a  MOV RBX,RDI
0013c84d  JMP 0x0013c79e

; =====================================================================
; CLOSURE: apr_palloc @ 0x00135870  (PLT thunk -> external via GOT 0x001a5940)
; Standard APR allocator; modeled in Rust, not recompiled.
; =====================================================================
00135870  JMP qword ptr [0x001a5940]

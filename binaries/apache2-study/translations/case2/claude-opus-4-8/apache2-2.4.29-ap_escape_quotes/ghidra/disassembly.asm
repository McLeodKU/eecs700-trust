; Raw disassembly as returned by GhidraMCP disassemble_function
; program: apache2
; function: ap_escape_quotes
; entry: 0013ae90  (image base 0x100000 + file offset 0x3ae90)
; NOTE: evidence record only. No decompiler was used. Produced via
;       mcp__ghidra__disassemble_function (listing/assembly view).
;
; Closure callee apr_palloc at 0013ae90->CALL 0x00134260 is a PLT thunk:
;   00134260  apr_palloc (thunk -> external apr_palloc @ 003a7a18)
;   disassemble_function on 00134260 returns the 6-byte PLT stub only
;   (JMP qword ptr [external]); it is an imported libapr symbol, not an
;   application-defined function, so its body is not present in this binary.

ap_escape_quotes  0013ae90
0013ae90  PUSH RBX
0013ae91  MOVZX EAX,byte ptr [RSI]
0013ae94  MOV RBX,RSI
0013ae97  TEST AL,AL
0013ae99  JZ 0x0013af70
0013ae9f  MOV RDX,RSI
0013aea2  XOR ECX,ECX
0013aea4  NOP dword ptr [RAX]
0013aea8  CMP AL,0x22
0013aeaa  LEA ESI,[RCX + 0x1]
0013aead  MOVZX R9D,byte ptr [RDX + 0x1]
0013aeb2  LEA R8,[RDX + 0x1]
0013aeb6  JZ 0x0013af38
0013aebc  CMP AL,0x5c
0013aebe  JNZ 0x0013af50
0013aec4  TEST R9B,R9B
0013aec7  JNZ 0x0013af60
0013aecd  ADD ESI,0x1
0013aed0  MOVSXD RSI,ESI
0013aed3  CALL 0x00134260
0013aed8  MOVZX EDX,byte ptr [RBX]
0013aedb  MOV RCX,RAX
0013aede  TEST DL,DL
0013aee0  JZ 0x0013af02
0013aee2  CMP DL,0x5c
0013aee5  JNZ 0x0013af7a
0013aeeb  CMP byte ptr [RBX + 0x1],0x0
0013aeef  JNZ 0x0013af10
0013aef1  ADD RBX,0x1
0013aef5  MOV byte ptr [RCX],DL
0013aef7  ADD RCX,0x1
0013aefb  MOVZX EDX,byte ptr [RBX]
0013aefe  TEST DL,DL
0013af00  JNZ 0x0013aee2
0013af02  MOV RSI,RCX
0013af05  MOV byte ptr [RSI],0x0
0013af08  POP RBX
0013af09  RET
0013af10  MOV byte ptr [RCX],0x5c
0013af13  MOVZX EDX,byte ptr [RBX + 0x1]
0013af17  LEA RDI,[RBX + 0x2]
0013af1b  LEA RSI,[RCX + 0x2]
0013af1f  MOV byte ptr [RCX + 0x1],DL
0013af22  MOVZX EDX,byte ptr [RBX + 0x2]
0013af26  CMP DL,0x22
0013af29  JZ 0x0013af9d
0013af2b  TEST DL,DL
0013af2d  JNZ 0x0013af92
0013af2f  MOV byte ptr [RSI],0x0
0013af32  POP RBX
0013af33  RET
0013af38  ADD ECX,0x2
0013af3b  MOV EAX,R9D
0013af3e  TEST AL,AL
0013af40  MOV RDX,R8
0013af43  JNZ 0x0013aea8
0013af49  MOV ESI,ECX
0013af4b  JMP 0x0013aecd
0013af50  MOV EAX,R9D
0013af53  MOV ECX,ESI
0013af55  JMP 0x0013af3e
0013af60  ADD ECX,0x2
0013af63  MOVZX EAX,byte ptr [RDX + 0x2]
0013af67  LEA R8,[RDX + 0x2]
0013af6b  JMP 0x0013af3e
0013af70  MOV ESI,0x1
0013af75  JMP 0x0013aed3
0013af7a  CMP DL,0x22
0013af7d  MOV RDI,RBX
0013af80  JNZ 0x0013aef1
0013af86  MOV byte ptr [RCX],0x5c
0013af89  LEA RSI,[RCX + 0x1]
0013af8d  MOVZX EDX,byte ptr [RDI]
0013af90  JMP 0x0013af2b
0013af92  MOV RCX,RSI
0013af95  MOV RBX,RDI
0013af98  JMP 0x0013aef1
0013af9d  MOV RCX,RSI
0013afa0  JMP 0x0013af86

apr_palloc  00134260  (PLT thunk -> external apr_palloc)
00134260  JMP qword ptr [-> external apr_palloc @ 003a7a18]

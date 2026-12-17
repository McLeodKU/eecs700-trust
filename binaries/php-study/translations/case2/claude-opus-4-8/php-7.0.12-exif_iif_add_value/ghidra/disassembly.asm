; BugSpray Q2 Case 2 - raw Ghidra disassembly (evidence record, no decompiler used)
; Binary: /binaries/php-study/build/2.4.23/exif.so  (x86:LE:64, shared object)
; Listings copied exactly as returned by GhidraMCP disassemble_function.
; Supporting data read with read_memory is noted at the end.

; =====================================================================
; TARGET: exif_iif_add_value  @ 0x00105df0  (unnamed in binary; FUN_00105df0)
;   Identified by structure: appends a parsed EXIF value into an
;   image_info_type section list; reached from zif_exif_read_data.
; =====================================================================
00105df0  TEST R9D,R9D
00105df3  JS 0x00105f43
00105df9  PUSH R15
00105dfb  PUSH R14
00105dfd  PUSH R13
00105dff  PUSH R12
00105e01  MOV R12,RDI
00105e04  PUSH RBP
00105e05  PUSH RBX
00105e06  MOV EBP,R8D
00105e09  MOVSXD R8,ESI
00105e0c  MOV R13D,ECX
00105e0f  XOR ECX,ECX
00105e11  SUB RSP,0x48
00105e15  MOV EBX,R9D
00105e18  MOV dword ptr [RSP + 0x24],R8D
00105e1d  SHL R8,0x4
00105e21  MOV qword ptr [RSP + 0x8],RDX
00105e26  LEA R14,[RDI + R8*0x1]
00105e2a  MOV EDX,0x20
00105e2f  MOV EAX,dword ptr [R14 + 0x120]
00105e36  MOV RDI,qword ptr [R14 + 0x128]
00105e3d  LEA ESI,[RAX + 0x1]
00105e40  MOVSXD RSI,ESI
00105e43  CALL 0x00104358
00105e48  MOVSXD RCX,dword ptr [R14 + 0x120]
00105e4f  MOV RDI,qword ptr [RSP + 0x8]
00105e54  MOV qword ptr [R14 + 0x128],RAX
00105e5b  MOV dword ptr [RSP + 0x10],EBX
00105e5f  SHL RCX,0x5
00105e63  LEA R15,[RAX + RCX*0x1]
00105e67  MOV qword ptr [R15 + 0x8],0x0
00105e6f  MOV qword ptr [R15 + 0x10],0x0
00105e77  MOV qword ptr [R15 + 0x18],0x0
00105e7f  MOV word ptr [R15],R13W
00105e83  MOV word ptr [R15 + 0x2],BP
00105e88  MOV dword ptr [R15 + 0x4],EBX
00105e8c  CALL 0x00104218
00105e91  CMP EBP,0xc
00105e94  MOV qword ptr [R15 + 0x10],RAX
00105e98  JA 0x00105eb0
00105e9a  LEA RSI,[0x10b928]
00105ea1  MOV EDX,EBP
00105ea3  MOVSXD RAX,dword ptr [RSI + RDX*0x4]
00105ea7  ADD RAX,RSI
00105eaa  JMP RAX
00105eb0  MOV ESI,0x7
00105eb5  MOV word ptr [R15],SI
00105eb9  TEST EBX,EBX
00105ebb  JZ 0x00105f19
00105ebd  CMP qword ptr [RSP + 0x80],0x0
00105ec6  JZ 0x00106140
00105ecc  CMP R13D,0x927c
00105ed3  MOVSXD RSI,EBX
00105ed6  JNZ 0x00105f00
00105ed8  MOV RDI,qword ptr [RSP + 0x80]
00105ee0  MOV qword ptr [RSP + 0x8],RSI
00105ee5  CALL 0x00104228
00105eea  MOV RSI,qword ptr [RSP + 0x8]
00105eef  CMP RSI,RAX
00105ef2  JC 0x00105f00
00105ef4  MOVSXD RSI,EAX
00105ef7  MOV dword ptr [RSP + 0x10],EAX
00105efb  NOP dword ptr [RAX + RAX*0x1]
00105f00  MOV RDI,qword ptr [RSP + 0x80]
00105f08  CALL 0x00104338
00105f0d  MOV qword ptr [R15 + 0x18],RAX
00105f11  MOV EAX,dword ptr [RSP + 0x10]
00105f15  MOV dword ptr [R15 + 0x4],EAX
00105f19  MOVZX ECX,byte ptr [RSP + 0x24]
00105f1e  MOV EAX,0x1
00105f23  SHL EAX,CL
00105f25  OR dword ptr [R12 + 0x118],EAX
00105f2d  ADD dword ptr [R14 + 0x120],0x1
00105f35  ADD RSP,0x48
00105f39  POP RBX
00105f3a  POP RBP
00105f3b  POP R12
00105f3d  POP R13
00105f3f  POP R14
00105f41  POP R15
00105f43  RET
00105f48  TEST EBX,EBX
00105f4a  JZ 0x00105f19
00105f4c  CMP EBX,0x1
00105f4f  MOV R13D,0x1
00105f55  JZ 0x00105f6d
00105f57  MOVSXD R13,EBX
00105f5a  XOR EDX,EDX
00105f5c  MOV ESI,0x8
00105f61  MOV RDI,R13
00105f64  CALL 0x00104220
00105f69  MOV qword ptr [R15 + 0x18],RAX
00105f6d  LEA RAX,[0x10bb40]
00105f74  MOVSXD RDX,EBP
00105f77  LEA R8D,[RBP + -0x3]
00105f7b  LEA R10,[R15 + 0x18]
00105f7f  MOV qword ptr [RSP + 0x38],R14
00105f84  MOVSXD RCX,dword ptr [RAX + RDX*0x4]
00105f88  MOV RAX,qword ptr [RSP + 0x80]
00105f90  XOR EDX,EDX
00105f92  MOV RBP,R8
00105f95  MOV qword ptr [RSP + 0x18],R10
00105f9a  MOV qword ptr [RSP + 0x8],RDX
00105f9f  MOV qword ptr [RSP + 0x30],R8
00105fa4  LEA R9,[RAX + 0x4]
00105fa8  MOV R14,RAX
00105fab  MOV qword ptr [RSP + 0x28],RCX
00105fb0  MOV qword ptr [RSP + 0x10],R9
00105fb5  NOP dword ptr [RAX]
00105fb8  MOV RAX,qword ptr [RSP + 0x10]
00105fbd  CMP EBX,0x1
00105fc0  LEA RDI,[RAX + -0x4]
00105fc4  JZ 0x00105fd8
00105fc6  MOV RAX,qword ptr [R15 + 0x18]
00105fca  MOV RCX,qword ptr [RSP + 0x8]
00105fcf  LEA RAX,[RAX + RCX*0x8]
00105fd3  MOV qword ptr [RSP + 0x18],RAX
00105fd8  CMP EBP,0x9
00105fdb  JA 0x0010606c
00105fe1  MOV RDX,qword ptr [RSP + 0x30]
00105fe6  LEA RAX,[0x10b95c]
00105fed  LEA RCX,[0x10b95c]
00105ff4  MOVSXD RAX,dword ptr [RAX + RDX*0x4]
00105ff8  ADD RAX,RCX
00105ffb  JMP RAX
00106000  CMP qword ptr [RSP + 0x80],0x0
00106009  JZ 0x00106140
0010600f  MOV RDI,qword ptr [RSP + 0x80]
00106017  MOVSXD RSI,EBX
0010601a  CALL 0x00104f40
0010601f  MOV RDI,qword ptr [RSP + 0x80]
00106027  MOV RBX,RAX
0010602a  MOVSXD RSI,EAX
0010602d  CALL 0x00104338
00106032  MOV dword ptr [R15 + 0x4],EBX
00106036  MOV qword ptr [R15 + 0x18],RAX
0010603a  JMP 0x00105f19
00106040  MOV ESI,dword ptr [RSP + 0x88]
00106047  CALL 0x00104f80
0010604c  MOV RDI,qword ptr [RSP + 0x18]
00106051  MOV dword ptr [RDI],EAX
00106053  MOV RDI,qword ptr [RSP + 0x10]
00106058  MOV ESI,dword ptr [RSP + 0x88]
0010605f  CALL 0x00104f80
00106064  MOV RDI,qword ptr [RSP + 0x18]
00106069  MOV dword ptr [RDI + 0x4],EAX
0010606c  ADD qword ptr [RSP + 0x8],0x1
00106072  MOV RDI,qword ptr [RSP + 0x28]
00106077  MOV RAX,qword ptr [RSP + 0x8]
0010607c  ADD qword ptr [RSP + 0x10],RDI
00106081  CMP RAX,R13
00106084  JNZ 0x00105fb8
0010608a  MOV R14,qword ptr [RSP + 0x38]
0010608f  JMP 0x00105f19
00106098  MOV ESI,dword ptr [RSP + 0x88]
0010609f  CALL 0x00104f80
001060a4  MOV RDX,qword ptr [RSP + 0x18]
001060a9  MOV dword ptr [RDX],EAX
001060ab  JMP 0x0010606c
001060b0  MOV RAX,qword ptr [RSP + 0x18]
001060b5  MOVSS XMM0,dword ptr [R14]
001060ba  MOVSS dword ptr [RAX],XMM0
001060be  MOV RAX,qword ptr [RSP + 0x18]
001060c3  MOVSD XMM0,qword ptr [R14]
001060c8  MOVSD qword ptr [RAX],XMM0
001060cc  JMP 0x0010606c
001060d0  MOV ECX,dword ptr [RSP + 0x88]
001060d7  MOV RAX,qword ptr [RSP + 0x10]
001060dc  TEST ECX,ECX
001060de  JZ 0x00106130
001060e0  MOVZX EAX,word ptr [RAX + -0x4]
001060e4  ROL AX,0x8
001060e8  MOVZX EAX,AX
001060eb  JMP 0x0010610c
001060f0  MOV EDX,dword ptr [RSP + 0x88]
001060f7  MOV RAX,qword ptr [RSP + 0x10]
001060fc  TEST EDX,EDX
001060fe  JZ 0x00106120
00106100  MOVZX EAX,word ptr [RAX + -0x4]
00106104  ROL AX,0x8
00106108  MOVZX EAX,AX
0010610b  CWDE
0010610c  MOV RDI,qword ptr [RSP + 0x18]
00106111  MOV dword ptr [RDI],EAX
00106113  JMP 0x0010606c
00106120  MOVZX EAX,word ptr [RAX + -0x4]
00106124  JMP 0x0010610b
00106130  MOVZX EAX,word ptr [RAX + -0x4]
00106134  JMP 0x0010610c
00106140  LEA RDI,[0x10a4cc]
00106147  MOV dword ptr [R15 + 0x4],0x0
0010614f  CALL 0x00104218
00106154  MOV qword ptr [R15 + 0x18],RAX
00106158  JMP 0x00105f19

; =====================================================================
; CLOSURE: php_strnlen  @ 0x00104f40  (unnamed; FUN_00104f40)
;   size_t strnlen(const char *s /*RDI*/, size_t maxlen /*RSI*/)
; =====================================================================
00104f40  XOR EAX,EAX
00104f42  TEST RDI,RDI
00104f45  JZ 0x00104f73
00104f47  TEST RSI,RSI
00104f4a  JZ 0x00104f73
00104f4c  CMP byte ptr [RDI],0x0
00104f4f  JZ 0x00104f73
00104f51  MOV EAX,0x1
00104f56  JMP 0x00104f6e
00104f60  LEA RDX,[RAX + 0x1]
00104f64  CMP byte ptr [RDI + RDX*0x1 + -0x1],0x0
00104f69  JZ 0x00104f78
00104f6b  MOV RAX,RDX
00104f6e  CMP RAX,RSI
00104f71  JNZ 0x00104f60
00104f73  RET
00104f78  RET

; =====================================================================
; CLOSURE: php_ifd_get32  @ 0x00104f80  (unnamed; FUN_00104f80)
;   uint32 php_ifd_get32(const void *p /*RDI*/, int motorola_intel /*ESI*/)
;   reads 4 bytes; BSWAP when motorola_intel != 0 (big-endian)
; =====================================================================
00104f80  TEST ESI,ESI
00104f82  MOV EAX,dword ptr [RDI]
00104f84  JNZ 0x00104f90
00104f86  RET
00104f90  BSWAP EAX
00104f92  RET

; =====================================================================
; Supporting data (read_memory, not disassembly):
;   php_tiff_bytes_per_format[] @ 0x0010bb40 (int32 x13, index=format):
;     {0,1,1,2,4,8,1,1,2,4,8,4,8}
;   switch table #1 @ 0x0010b928 (int32 x13, rel to 0x0010b928, index=format):
;     fmt0->0x105eb0  fmt1(BYTE)->0x105eb9  fmt2(STRING)->0x106000
;     fmt3(USHORT)->0x105f48  fmt4(ULONG)->0x105f48  fmt5(URATIONAL)->0x105f48
;     fmt6(SBYTE)->0x105eb9  fmt7(UNDEFINED)->0x105ebd  fmt8(SSHORT)->0x105f48
;     fmt9(SLONG)->0x105f48  fmt10(SRATIONAL)->0x105f48  fmt11(SINGLE)->0x105f48
;     fmt12(DOUBLE)->0x105f48
;   switch table #2 @ 0x0010b95c (int32 x10, rel to 0x0010b95c, index=format-3):
;     USHORT->0x1060d0 ULONG->0x106098 URATIONAL->0x106040 SBYTE(unused)->0x10606c
;     UNDEFINED(unused)->0x10606c SSHORT->0x1060f0 SLONG->0x106098
;     SRATIONAL->0x106040 SINGLE->0x1060b0 DOUBLE->0x1060be
;   string @ 0x0010a4cc = "" (single NUL byte); passed to estrdup when value==NULL
; Thunks (library/engine, modeled as stubs in the Rust port):
;   0x00104358 _safe_erealloc   0x00104218 _estrdup   0x00104338 _estrndup
;   0x00104220 _safe_emalloc    0x00104228 strlen

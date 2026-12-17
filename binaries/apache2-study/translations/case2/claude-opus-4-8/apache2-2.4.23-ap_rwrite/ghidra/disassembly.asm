; BugSpray Q2 Case 2 - raw Ghidra disassembly evidence (no decompiler used)
; Program: apache2 (Apache httpd 2.4.23, amd64, x86:LE:64:default)
; Source: GhidraMCP disassemble_function (machine-level listing only)
; Target + application-defined closure functions. APR/core callees are
; imported/stubbed and are not disassembled here (listed in function_inventory.csv).

; ============================================================
; ap_rwrite  @ 0013f9e0   (TARGET)
; signature: int ap_rwrite(void *buf, int nbyte, request_rec *r)
; ============================================================
0013f9e0  PUSH RBX
0013f9e1  MOV RAX,qword ptr [RDX + 0x8]
0013f9e5  MOV EAX,dword ptr [RAX + 0x9c]
0013f9eb  TEST EAX,EAX
0013f9ed  JNZ 0x0013fa10
0013f9ef  MOV RCX,RDI
0013f9f2  MOV EBX,ESI
0013f9f4  MOV RDI,RDX
0013f9f7  MOVSXD RDX,ESI
0013f9fa  MOV RSI,RCX
0013f9fd  CALL 0x0013e230
0013fa02  TEST EAX,EAX
0013fa04  JNZ 0x0013fa10
0013fa06  MOV EAX,EBX
0013fa08  POP RBX
0013fa09  RET
0013fa10  MOV EBX,0xffffffff
0013fa15  MOV EAX,EBX
0013fa17  POP RBX
0013fa18  RET

; ============================================================
; buffer_output  @ 0013e230   (CLOSURE, static)
; signature: apr_status_t buffer_output(request_rec *r, char *str, apr_size_t len)
; ============================================================
0013e230  PUSH R15
0013e232  PUSH R14
0013e234  PUSH R13
0013e236  PUSH R12
0013e238  PUSH RBP
0013e239  PUSH RBX
0013e23a  XOR EBP,EBP
0013e23c  SUB RSP,0x8
0013e240  TEST RDX,RDX
0013e243  JNZ 0x0013e260
0013e245  ADD RSP,0x8
0013e249  MOV EAX,EBP
0013e24b  POP RBX
0013e24c  POP RBP
0013e24d  POP R12
0013e24f  POP R13
0013e251  POP R14
0013e253  POP R15
0013e255  RET
0013e260  MOV RBX,RDI
0013e263  MOV RBP,RDX
0013e266  MOV R12,RSI
0013e269  MOV R15,qword ptr [RDI + 0x8]
0013e26d  CALL 0x0013e190
0013e272  CMP RAX,qword ptr [RBX + 0x1a8]
0013e279  MOV R13,RAX
0013e27c  MOV R14,qword ptr [RAX + 0x8]
0013e280  JZ 0x0013e2d0
0013e282  MOV RDX,qword ptr [R15 + 0x80]
0013e289  MOV RSI,RBP
0013e28c  MOV RDI,R12
0013e28f  CALL 0x00131ae0
0013e294  MOV RSI,qword ptr [R14 + 0x8]
0013e298  MOV RDI,qword ptr [RBX + 0x1a8]
0013e29f  LEA RDX,[RSI + 0x8]
0013e2a3  MOV qword ptr [RAX],RDX
0013e2a6  MOV RDX,qword ptr [RSI + 0x10]
0013e2aa  MOV qword ptr [RAX + 0x8],RDX
0013e2ae  MOV RDX,qword ptr [RSI + 0x10]
0013e2b2  MOV qword ptr [RDX],RAX
0013e2b5  MOV qword ptr [RSI + 0x10],RAX
0013e2b9  CALL 0x0013c390
0013e2be  MOV RDI,qword ptr [R14 + 0x8]
0013e2c2  MOV EBP,EAX
0013e2c4  CALL 0x00132280
0013e2c9  JMP 0x0013e245
0013e2d0  MOV RDI,qword ptr [R14]
0013e2d3  TEST RDI,RDI
0013e2d6  JZ 0x0013e300
0013e2d8  MOV RDX,qword ptr [R13 + 0x10]
0013e2dc  LEA RSI,[0x13c3f0]
0013e2e3  ADD RSP,0x8
0013e2e7  POP RBX
0013e2e8  MOV R8,RBP
0013e2eb  MOV RCX,R12
0013e2ee  POP RBP
0013e2ef  POP R12
0013e2f1  POP R13
0013e2f3  POP R14
0013e2f5  POP R15
0013e2f7  JMP 0x00132300
0013e300  MOV RDI,qword ptr [RBX]
0013e303  MOV RSI,qword ptr [R15 + 0x80]
0013e30a  CALL 0x00131f90
0013e30f  MOV RDI,RAX
0013e312  MOV qword ptr [R14],RAX
0013e315  JMP 0x0013e2d8

; ============================================================
; insert_old_write_filter  @ 0013e190   (CLOSURE, static)
; signature: ap_filter_t *insert_old_write_filter(request_rec *r)
; ============================================================
0013e190  MOV RAX,qword ptr [RDI + 0x1a8]
0013e197  TEST RAX,RAX
0013e19a  JZ 0x0013e1be
0013e19c  MOV RCX,qword ptr [0x0039ee80]
0013e1a3  CMP RCX,qword ptr [RAX]
0013e1a6  JNZ 0x0013e1b5
0013e1a8  JMP 0x0013e222
0013e1b0  CMP qword ptr [RAX],RCX
0013e1b3  JZ 0x0013e220
0013e1b5  MOV RAX,qword ptr [RAX + 0x10]
0013e1b9  TEST RAX,RAX
0013e1bc  JNZ 0x0013e1b0
0013e1be  PUSH RBP
0013e1bf  PUSH RBX
0013e1c0  MOV RBX,RDI
0013e1c3  MOV ESI,0x10
0013e1c8  SUB RSP,0x8
0013e1cc  MOV RDI,qword ptr [RDI]
0013e1cf  CALL 0x00131e20
0013e1d4  MOV RBP,RAX
0013e1d7  MOV qword ptr [RAX],0x0
0013e1de  MOV qword ptr [RAX + 0x8],0x0
0013e1e6  MOV RAX,qword ptr [RBX + 0x8]
0013e1ea  MOV RDI,qword ptr [RBX]
0013e1ed  MOV RSI,qword ptr [RAX + 0x80]
0013e1f4  CALL 0x00131f90
0013e1f9  MOV RCX,qword ptr [RBX + 0x8]
0013e1fd  LEA RDI,[0x1796d5]
0013e204  MOV qword ptr [RBP + 0x8],RAX
0013e208  MOV RDX,RBX
0013e20b  MOV RSI,RBP
0013e20e  CALL 0x0013c180
0013e213  MOV RAX,qword ptr [RBX + 0x1a8]
0013e21a  ADD RSP,0x8
0013e21e  POP RBX
0013e21f  POP RBP
0013e220  RET
0013e222  RET

; ============================================================
; ap_filter_flush  @ 0013c3f0   (CLOSURE, flush callback referenced by buffer_output)
; signature: apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx)
; ============================================================
0013c3f0  PUSH RBP
0013c3f1  PUSH RBX
0013c3f2  MOV RBX,RDI
0013c3f5  MOV RDI,RSI
0013c3f8  MOV RSI,RBX
0013c3fb  SUB RSP,0x8
0013c3ff  CALL 0x0013c390
0013c404  MOV RDI,RBX
0013c407  MOV EBP,EAX
0013c409  CALL 0x00132280
0013c40e  ADD RSP,0x8
0013c412  MOV EAX,EBP
0013c414  POP RBX
0013c415  POP RBP
0013c416  RET

; referenced data:
;   0x0039ee80  ap_old_write_func   (ap_filter_rec_t* global; frec identity for OLD_WRITE)
;   0x001796d5  "OLD_WRITE"         (filter name string passed to ap_add_output_filter)

; ============================================================
; APR / httpd-core callees in the closure — intentionally NOT disassembled.
; These are standard APR / core library routines (well-known behavior); per
; scope they are modeled as faithful Rust stubs rather than recompiled, so
; their bodies were not read from the binary. Listed here for completeness.
; status: not_disassembled (modeled as stub)
; ============================================================
; apr_bucket_transient_create  @ 0x00131ae0   not_disassembled (stub)
; apr_brigade_write            @ 0x00132300   not_disassembled (stub)
; apr_brigade_create           @ 0x00131f90   not_disassembled (stub)
; apr_brigade_cleanup          @ 0x00132280   not_disassembled (stub)
; ap_pass_brigade              @ 0x0013c390   not_disassembled (stub)
; ap_add_output_filter         @ 0x0013c180   not_disassembled (stub)
; apr_palloc                   @ 0x00131e20   not_disassembled (stub)

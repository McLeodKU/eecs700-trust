; BugSpray Q2 Case 2 — raw Ghidra disassembly (evidence record, NOT a translation step)
; Binary: /binaries/apache2-study/build/2.4.43/rootfs/usr/sbin/apache2
; Language: x86:LE:64:default (x86-64, little-endian). Image base 0x100000.
; No decompiler tool was invoked. Listings below are exactly as returned by
; GhidraMCP disassemble_function.
; ----------------------------------------------------------------------------

; === TARGET: ap_rwrite  @ 0x00144e00  (file offset 0x44e00, size 56) ===
; signature (ABI-recovered): int ap_rwrite(const void *buf /RDI/, int nbyte /ESI/, request_rec *r /RDX/)
00144e00  PUSH R12
00144e02  MOV RAX,qword ptr [RDX + 0x8]        ; RAX = r->connection
00144e06  MOV EAX,dword ptr [RAX + 0x9c]       ; EAX = connection->aborted (32-bit word)
00144e0c  TEST EAX,EAX
00144e0e  JNZ 0x00144e30                       ; if aborted -> return -1
00144e10  MOV R8,RDI                           ; R8 = buf
00144e13  MOV R12D,ESI                         ; R12D = nbyte (saved as return value)
00144e16  MOV RDI,RDX                          ; arg1 = r
00144e19  MOVSXD RDX,ESI                        ; arg3 = (apr_size_t)(int)nbyte  (SIGN-EXTEND 32->64)
00144e1c  MOV RSI,R8                           ; arg2 = buf
00144e1f  CALL 0x00142c50                      ; buffer_output(r, buf, len)
00144e24  TEST EAX,EAX
00144e26  JNZ 0x00144e30                       ; if rv != APR_SUCCESS -> return -1
00144e28  MOV EAX,R12D                         ; return nbyte
00144e2b  POP R12
00144e2d  RET
00144e30  MOV R12D,0xffffffff                  ; return value = -1
00144e36  JMP 0x00144e28

; === CLOSURE: buffer_output  (FUN_00142c50)  @ 0x00142c50  (size 222) ===
; static apr_status_t buffer_output(request_rec *r /RDI/, const char *str /RSI/, apr_size_t len /RDX/)
00142c50  PUSH R15
00142c52  PUSH R14
00142c54  PUSH R13
00142c56  PUSH R12
00142c58  XOR R12D,R12D                        ; rv = APR_SUCCESS (0)
00142c5b  PUSH RBP
00142c5c  PUSH RBX
00142c5d  SUB RSP,0x8
00142c61  TEST RDX,RDX                         ; if (len == 0)
00142c64  JNZ 0x00142c80
00142c66  ADD RSP,0x8                          ;   return rv (0)
00142c6a  MOV EAX,R12D
00142c6d  POP RBX
00142c6e  POP RBP
00142c6f  POP R12
00142c71  POP R13
00142c73  POP R14
00142c75  POP R15
00142c77  RET
00142c80  MOV R14,qword ptr [RDI + 0x8]        ; R14 = c = r->connection
00142c84  MOV RBX,RDI                          ; RBX = r
00142c87  MOV R13,RSI                          ; R13 = str
00142c8a  MOV RBP,RDX                          ; RBP = len
00142c8d  CALL 0x00142bc0                      ; f = insert_old_write(r)
00142c92  MOV R15,qword ptr [RAX + 0x8]        ; R15 = f->ctx
00142c96  MOV R12,RAX                          ; R12 = f
00142c99  CMP qword ptr [RBX + 0x1a8],RAX      ; (r->output_filters == f) ?
00142ca0  JNZ 0x00142cd0
00142ca2  MOV RDI,qword ptr [R15]              ; RDI = ctx->bb   (offset 0)
00142ca5  TEST RDI,RDI
00142ca8  JZ 0x00142d20                        ; if ctx->bb == NULL -> create it
00142caa  MOV RDX,qword ptr [R12 + 0x10]       ; arg3 = f->next (flush ctx)
00142caf  LEA RSI,[0x140c80]                   ; arg2 = ap_filter_flush
00142cb6  MOV R8,RBP                           ; arg5 = len
00142cb9  MOV RCX,R13                          ; arg4 = str
00142cbc  ADD RSP,0x8
00142cc0  POP RBX
00142cc1  POP RBP
00142cc2  POP R12
00142cc4  POP R13
00142cc6  POP R14
00142cc8  POP R15
00142cca  JMP 0x00135f10                       ; tail: apr_brigade_write(bb, ap_filter_flush, f->next, str, len)
00142cd0  MOV RDX,qword ptr [R14 + 0x80]       ; arg3 = c->bucket_alloc
00142cd7  MOV RSI,RBP                          ; arg2 = len
00142cda  MOV RDI,R13                          ; arg1 = str
00142cdd  CALL 0x001353e0                      ; b = apr_bucket_transient_create(str, len, c->bucket_alloc)
00142ce2  MOV RSI,qword ptr [R15 + 0x8]        ; RSI = ctx->tmp_bb (offset 8)
00142ce6  MOV RDI,qword ptr [RBX + 0x1a8]      ; RDI = r->output_filters
00142ced  LEA RDX,[RSI + 0x8]
00142cf1  MOV qword ptr [RAX],RDX              ; b->link.next  (APR_BRIGADE_INSERT_TAIL)
00142cf4  MOV RDX,qword ptr [RSI + 0x10]
00142cf8  MOV qword ptr [RAX + 0x8],RDX        ; b->link.prev
00142cfc  MOV RDX,qword ptr [RSI + 0x10]
00142d00  MOV qword ptr [RDX],RAX
00142d03  MOV qword ptr [RSI + 0x10],RAX       ; splice bucket at tail of tmp_bb
00142d07  CALL 0x00140c20                      ; rv = ap_pass_brigade(r->output_filters, tmp_bb)
00142d0c  MOV RDI,qword ptr [R15 + 0x8]        ; RDI = ctx->tmp_bb
00142d10  MOV R12D,EAX                         ; rv
00142d13  CALL 0x00135e60                      ; apr_brigade_cleanup(tmp_bb)
00142d18  JMP 0x00142c66                       ; return rv
00142d20  MOV RDI,qword ptr [RBX]              ; arg1 = r->pool
00142d23  MOV RSI,qword ptr [R14 + 0x80]       ; arg2 = c->bucket_alloc
00142d2a  CALL 0x00135a30                      ; bb = apr_brigade_create(pool, bucket_alloc)
00142d2f  MOV qword ptr [R15],RAX              ; ctx->bb = bb   (offset 0)
00142d32  MOV RDI,RAX
00142d35  JMP 0x00142caa

; === CLOSURE: insert_old_write  (FUN_00142bc0)  @ 0x00142bc0  (size 133) ===
; static ap_filter_t *insert_old_write(request_rec *r /RDI/)
00142bc0  PUSH RBP
00142bc1  PUSH RBX
00142bc2  MOV RBX,RDI                          ; RBX = r
00142bc5  SUB RSP,0x8
00142bc9  MOV RAX,qword ptr [RDI + 0x1a8]      ; RAX = f = r->output_filters
00142bd0  TEST RAX,RAX
00142bd3  JZ 0x00142bf8                        ; if none -> install
00142bd5  MOV RDX,qword ptr [0x001aa0a0]       ; RDX = ap_old_write_func (filter rec global)
00142bdc  JMP 0x00142be9
00142be0  MOV RAX,qword ptr [RAX + 0x10]       ; f = f->next
00142be4  TEST RAX,RAX
00142be7  JZ 0x00142bf8                        ; end of chain -> install
00142be9  CMP qword ptr [RAX],RDX              ; f->frec == ap_old_write_func ?
00142bec  JNZ 0x00142be0
00142bee  ADD RSP,0x8                          ; found: return f
00142bf2  POP RBX
00142bf3  POP RBP
00142bf4  RET
00142bf8  MOV RDI,qword ptr [RBX]              ; r->pool
00142bfb  MOV ESI,0x10                         ; size = 16
00142c00  CALL 0x00135870                      ; ctx = apr_palloc(pool, 16)
00142c05  PXOR XMM0,XMM0
00142c09  MOV RBP,RAX                          ; RBP = ctx
00142c0c  MOVUPS xmmword ptr [RAX],XMM0        ; zero ctx[0..16)
00142c0f  MOV RAX,qword ptr [RBX + 0x8]        ; c = r->connection
00142c13  MOV RDI,qword ptr [RBX]              ; r->pool
00142c16  MOV RSI,qword ptr [RAX + 0x80]       ; c->bucket_alloc
00142c1d  CALL 0x00135a30                      ; tmp_bb = apr_brigade_create(pool, bucket_alloc)
00142c22  MOV RCX,qword ptr [RBX + 0x8]        ; arg4 = c
00142c26  MOV RDX,RBX                          ; arg3 = r
00142c29  MOV RSI,RBP                          ; arg2 = ctx
00142c2c  MOV qword ptr [RBP + 0x8],RAX        ; ctx->tmp_bb = tmp_bb  (offset 8)
00142c30  LEA RDI,[0x182395]                   ; arg1 = "OLD_WRITE"
00142c37  CALL 0x00140a30                      ; ap_add_output_filter("OLD_WRITE", ctx, r, c)
00142c3c  MOV RAX,qword ptr [RBX + 0x1a8]      ; return r->output_filters (now head = new filter)
00142c43  ADD RSP,0x8
00142c47  POP RBX
00142c48  POP RBP
00142c49  RET

; === CLOSURE: ap_filter_flush  @ 0x00140c80  (size 43) ===
; apr_status_t ap_filter_flush(apr_bucket_brigade *bb /RDI/, void *ctx=f /RSI/)
00140c80  PUSH R12
00140c82  PUSH RBP
00140c83  MOV RBP,RDI                          ; RBP = bb
00140c86  MOV RDI,RSI                          ; arg1 = f (ctx)
00140c89  MOV RSI,RBP                          ; arg2 = bb
00140c8c  SUB RSP,0x8
00140c90  CALL 0x00140c20                      ; rv = ap_pass_brigade(f, bb)
00140c95  MOV RDI,RBP
00140c98  MOV R12D,EAX
00140c9b  CALL 0x00135e60                      ; apr_brigade_cleanup(bb)
00140ca0  ADD RSP,0x8
00140ca4  MOV EAX,R12D
00140ca7  POP RBP
00140ca8  POP R12
00140caa  RET

; ============================================================================
; MODELED EXTERNAL APIs (APR / Apache core) — identified via symbols & xrefs,
; intentionally NOT disassembled (out of scope; modeled as Rust equivalents).
; They are not listed as closure rows in function_inventory.csv.
;   ap_pass_brigade              @ 0x00140c20   (output-filter chain; stubbed)
;   ap_add_output_filter         @ 0x00140a30   (filter install; stubbed)
;   apr_brigade_create           @ 0x00135a30   (APR; modeled)
;   apr_brigade_write            @ 0x00135f10   (APR; modeled — consumes str[..len])
;   apr_brigade_cleanup          @ 0x00135e60   (APR; modeled)
;   apr_bucket_transient_create  @ 0x001353e0   (APR; modeled — reads str[..len])
;   apr_palloc                   @ 0x00135870   (APR pool alloc; modeled)
; Global: ap_old_write_func filter rec @ 0x001aa0a0 ; string "OLD_WRITE" @ 0x00182395

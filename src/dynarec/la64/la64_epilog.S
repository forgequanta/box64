// SPDX-License-Identifier: MIT
#define ASM_MAPPING 1
#include "la64_mapping.h"
#undef ASM_MAPPING

//la64 epilog for dynarec
//Save stuff, prepare stack and register
//called with pointer to emu as 1st parameter
//and address to jump to as 2nd parameter

.text
.align 4

.global la64_epilog
.global la64_epilog_fast

la64_epilog:
    // update register -> emu
    LA64_STORE_GPRS_TO_EMU
    // restore xFlags from LBT.eflags and store merged EFLAGS
    LA64_MERGE_AND_STORE_EFLAGS
    st.d   RIP,   Emu, (8 * 17) // put back reg value in emu, including EIP (so $r29 must be EIP now)
    // fallback to epilog_fast now, just restoring saved regs
la64_epilog_fast:
    // spill FCSR3 round mode back to mxcsr
    movfcsr2gr $r19, $fcsr3
    bstrpick.w $r19, $r19, 9, 8
    sub.w     $r19, $r0, $r19
    andi      $r19, $r19, 3
    ld.w      $r20, Emu, EMU_MXCSR
    bstrins.d $r20, $r19, 14, 13
    st.w      $r20, Emu, EMU_MXCSR
    movgr2fcsr $fcsr3, $r0
    addi.d $sp, SavedSP, 0      // restore save sp from xSavedSP
    // restore all used register
    ld.d   $r1,  $sp, (8 * 0) // load ra
    ld.d   $r22, $sp, (8 * 1) // load fp
    ld.d   $r23, $sp, (8 * 2)
    ld.d   $r24, $sp, (8 * 3)
    ld.d   $r25, $sp, (8 * 4)
    ld.d   $r26, $sp, (8 * 5)
    ld.d   $r27, $sp, (8 * 6)
    ld.d   $r28, $sp, (8 * 7)
    ld.d   $r29, $sp, (8 * 8)
    ld.d   $r30, $sp, (8 * 9)
    ld.d   $r31, $sp, (8 * 10)
    fld.d  $f24, $sp, (8 * 11)
    fld.d  $f25, $sp, (8 * 12)
    fld.d  $f26, $sp, (8 * 13)
    fld.d  $f27, $sp, (8 * 14)
    fld.d  $f28, $sp, (8 * 15)
    fld.d  $f29, $sp, (8 * 16)
    fld.d  $f30, $sp, (8 * 17)
    fld.d  $f31, $sp, (8 * 18)
    addi.d $sp,  $sp, (8 * 20)
    // end, return
    ret

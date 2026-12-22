// SPDX-License-Identifier: MIT
#ifndef __LA64_MAPPING_H__
#define __LA64_MAPPING_H__

// LA64 Register Mapping Scheme
/*****************************************************************************************
name    alias  mapping      native description              Box64 description       saver
******************************************************************************************
r0      zero   native zero  Hard-wired zero                 N/A                     -
r1      ra     native ra    Return address                  N/A                     Caller
r2      tp     -            Thread pointer                  N/A                     -
r3      sp     native sp    Stack pointer                   N/A                     Callee
r4      a0     RDI          Function argument/return val.   -                       Caller
r5      a1     RSI          Function argument/return val.   -                       Caller
r6      a2     RDX          Function argument               -                       Caller
r7      a3     RCX          Function argument               -                       Caller
r8      a4     R8           Function argument               -                       Caller
r9      a5     R9           Function argument               -                       Caller
r10     a6     RBX          Function argument               -                       Caller
r11     a7     RSP          Function argument               -                       Caller
r12     t0     RAX          Temporary                       -                       Caller
r13     t1     RBP          Temporary                       -                       Caller
r14     t2     x1           Temporary                       Scratch                 Caller
r15     t3     x2           Temporary                       Scratch                 Caller
r16     t4     x3           Temporary                       Scratch                 Caller
r17     t5     x4           Temporary                       Scratch                 Caller
r18     t6     x5           Temporary                       Scratch                 Caller
r19     t7     x6           Temporary                       Scratch                 Caller
r20     t8     x7           Temporary                       Scratch                 Caller
r21     rx     -            Reserved                        X87 Precision Control   -
r22     fp     SavedSP      Saved register/frame pointer    -                       Callee
r23     s0     R10          Saved register                  -                       Callee
r24     s1     R11          Saved register                  -                       Callee
r25     s2     R12          Saved register                  -                       Callee
r26     s3     R13          Saved register                  -                       Callee
r27     s4     R14          Saved register                  -                       Callee
r28     s5     R15          Saved register                  -                       Callee
r29     s6     RIP          Saved register                  -                       Callee
r30     s7     FLAGS        Saved register                  -                       Callee
r31     s8     xEmu         Saved register                  The Emu struct          Callee
******************************************************************************************/

#ifndef ASM_MAPPING

// x86 Register mapping
#define xRAX     12
#define xRCX     7
#define xRDX     6
#define xRBX     10
#define xRSP     11
#define xRBP     13
#define xRSI     5
#define xRDI     4
#define xR8      8
#define xR9      9
#define xR10     23
#define xR11     24
#define xR12     25
#define xR13     26
#define xR14     27
#define xR15     28
#define xFlags   30
#define xRIP     29
#define xSavedSP 22

// convert a x86 register to native according to the register mapping
#define TO_NAT(A) (((uint8_t[]) { 12, 7, 6, 10, 11, 13, 5, 4, 8, 9, 23, 24, 25, 26, 27, 28 })[(A)])
#define IS_GPR(A) (((uint8_t[]) { 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0 })[(A)])
#define TO_X64(A) (((int8_t[]) { -1, -1, -1, -1, 7, 6, 2, 1, 8, 9, 3, 4, 0, 5, -1, -1, -1, -1, -1, -1, -1, -1, -1, 10, 11, 12, 13, 14, 15, -1, -1, -1 })[(A)])

// scratch registers
#define x1 14
#define x2 15
#define x3 16
#define x4 17
#define x5 18
#define x6 19
#define x7 20

#define x87pc 21

// emu is $r31
#define xEmu 31
// LA64 RA
#define xRA 1
#define ra  xRA
// LA64 SP
#define xSP 3
// LA64 args
#define A0 4
#define A1 5
#define A2 6
#define A3 7
#define A4 8
#define A5 9
#define A6 10
#define A7 11
// xZR regs
#define xZR 0
#define wZR xZR
#define r0  xZR

#define fcc0 0
#define fcc1 1
#define fcc2 2
#define fcc3 3
#define fcc4 4
#define fcc5 5
#define fcc6 6
#define fcc7 7 // reserved for comis fusion

#define cAF  0x0
#define cUN  0x8
#define cEQ  0x4
#define cUEQ 0xC
#define cLT  0x2
#define cULT 0xA
#define cLE  0x6
#define cULE 0xE
#define cNE  0x10
#define cOR  0x14
#define cUNE 0x18
#define sAF  0x1
#define sUN  0x9
#define sEQ  0x5
#define sUEQ 0xD
#define sLT  0x3
#define sULT 0xB
#define sLE  0x7
#define sULE 0xF
#define sNE  0x11
#define sOR  0x15
#define sUNE 0x19

#define FCSR0 0
#define FCSR1 1
#define FCSR2 2
#define FCSR3 3

#define FR_V 28
#define FR_Z 27
#define FR_O 26
#define FR_U 25
#define FR_I 24

#else

// x86 Register mapping
#define RAX     $r12
#define RCX     $r7
#define RDX     $r6
#define RBX     $r10
#define RSP     $r11
#define RBP     $r13
#define RSI     $r5
#define RDI     $r4
#define R8      $r8
#define R9      $r9
#define R10     $r23
#define R11     $r24
#define R12     $r25
#define R13     $r26
#define R14     $r27
#define R15     $r28
#define Flags   $r30
#define RIP     $r29
#define Emu     $r31
#define SavedSP $r22

// Store all guest GPRs into emu->regs (offsets match x64emu_t.regs[16]).
.macro LA64_STORE_GPRS_TO_EMU
    st.d   RAX, Emu, (8 * 0)
    st.d   RCX, Emu, (8 * 1)
    st.d   RDX, Emu, (8 * 2)
    st.d   RBX, Emu, (8 * 3)
    st.d   RSP, Emu, (8 * 4)
    st.d   RBP, Emu, (8 * 5)
    st.d   RSI, Emu, (8 * 6)
    st.d   RDI, Emu, (8 * 7)
    st.d   R8,  Emu, (8 * 8)
    st.d   R9,  Emu, (8 * 9)
    st.d   R10, Emu, (8 * 10)
    st.d   R11, Emu, (8 * 11)
    st.d   R12, Emu, (8 * 12)
    st.d   R13, Emu, (8 * 13)
    st.d   R14, Emu, (8 * 14)
    st.d   R15, Emu, (8 * 15)
.endm

// Merge LBT-maintained flag bits into Flags and store guest EFLAGS.
.macro LA64_MERGE_AND_STORE_EFLAGS
    la.global $r19, cpuext
    ldptr.d   $r19, $r19, 0
    andi      $r19, $r19, 1
    beqz      $r19, 1f
    ori       $r19, $r0, 0b100011010101
    andn      $r20, Flags, $r19
    x86mfflag $r19, 0b111111
    or        $r20, $r20, $r19
    st.d      $r20, Emu, (8 * 16)
    b         2f
1:
    st.d      Flags, Emu, (8 * 16)
2:
.endm

// Spill full guest state for a signal-safe boundary: critical control
// registers/first (so even a signal in the middle of the sequence can
// recover the rest from the host ucontext), then the remaining GPRs.
.macro LA64_SPILL_GUEST_STATE
    st.d   RSP, Emu, (8 * 4)
    st.d   RIP, Emu, (8 * 17)
    LA64_MERGE_AND_STORE_EFLAGS
    st.d   RAX, Emu, (8 * 0)
    st.d   RCX, Emu, (8 * 1)
    st.d   RDX, Emu, (8 * 2)
    st.d   RBX, Emu, (8 * 3)
    st.d   RBP, Emu, (8 * 5)
    st.d   RSI, Emu, (8 * 6)
    st.d   RDI, Emu, (8 * 7)
    st.d   R8,  Emu, (8 * 8)
    st.d   R9,  Emu, (8 * 9)
    st.d   R10, Emu, (8 * 10)
    st.d   R11, Emu, (8 * 11)
    st.d   R12, Emu, (8 * 12)
    st.d   R13, Emu, (8 * 13)
    st.d   R14, Emu, (8 * 14)
    st.d   R15, Emu, (8 * 15)
.endm

#ifdef LA64_ABI_1

.macro ret
    jr  $ra
.endm

#endif // LA64_ABI_1

#endif // ASM_MAPPING

#define EMU_MXCSR 800

#endif //__LA64_MAPPING_H__

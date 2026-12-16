// SPDX-License-Identifier: MIT
#include <fenv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>

#include "debug.h"
#include "box64stack.h"
#include "x64emu.h"
#include "x64emu_private.h"
#include "x64run_private.h"
#include "x64primop.h"
#include "x64trace.h"
#include "x87emu_private.h"
#include "x87emu_setround.h"
#include "box64context.h"
#include "bridge.h"

#include "modrm.h"

#ifdef TEST_INTERPRETER
uintptr_t TestD9(x64test_t *test, rex_t rex, uintptr_t addr)
#else
uintptr_t RunD9(x64emu_t *emu, rex_t rex, uintptr_t addr)
#endif
{
    uint8_t nextop;
    int32_t tmp32s;
    uint64_t ll;
    float f;
    reg64_t *oped;
    int oldround;
    #ifdef TEST_INTERPRETER
    x64emu_t*emu = test->emu;
    #endif

    nextop = F8;
    if(MODREG)
    switch (nextop) {
        case 0xC0:
        case 0xC1:
        case 0xC2:
        case 0xC3:
        case 0xC4:
        case 0xC5:
        case 0xC6:
        case 0xC7:  /* FLD STx */
            {
                int i = nextop&7;
                fpu_ld_t ld = STld(i);
                int ld_valid = fpu_ld80_raw_valid(emu, i);
                ll = ST(i).q;
                fpu_do_push(emu);
                ST0.q = ll;
                if(ld_valid)
                    STld(0) = ld;
                else
                    fpu_ld80_clear(emu, 0);
                break;
            }
        case 0xC8:
        case 0xC9:
        case 0xCA:
        case 0xCB:
        case 0xCC:
        case 0xCD:
        case 0xCE:
        case 0xCF:  /* FXCH STx */
            {
                int i = nextop&7;
                fpu_ld80_swap(emu, 0, i);
                break;
            }

        case 0xD0:  /* FNOP */
            break;

        case 0xD8:  /* FSTPNCE ST0, STx */
        case 0xD9:
        case 0xDA:
        case 0xDB:
        case 0xDC:
        case 0xDD:
        case 0xDE:
        case 0xDF:
            fpu_ld80_copy(emu, nextop&7, 0);
            fpu_do_pop(emu);
            break;
        case 0xE0:  /* FCHS */
            {
                int i = fpu_ld80_raw_valid(emu, 0);
                fpu_ll_clear(emu, 0);
                ST0.d = -ST0.d;
                if(i) {
#ifdef HAVE_LD80BITS
                    STld(0).ld = -STld(0).ld;
#else
                    STld(0).ld.l.upper ^= 0x8000;
#endif
                    STld(0).uref = ST0.q;
                } else
                    fpu_ld80_clear(emu, 0);
                break;
            }
        case 0xE1:  /* FABS */
            {
                int i = fpu_ld80_raw_valid(emu, 0);
                fpu_ll_clear(emu, 0);
                ST0.d = fabs(ST0.d);
                if(i) {
#ifdef HAVE_LD80BITS
                    STld(0).ld = fabsl(STld(0).ld);
#else
                    STld(0).ld.l.upper &= 0x7fff;
#endif
                    STld(0).uref = ST0.q;
                } else
                    fpu_ld80_clear(emu, 0);
                break;
            }
        
        case 0xE4:  /* FTST */
            fpu_ftst(emu);
            break;
        case 0xE5:  /* FXAM */
            fpu_fxam(emu);
            break;

        case 0xE8:  /* FLD1 */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 1.0L);
            break;
        case 0xE9:  /* FLDL2T */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 3.321928094887362347870319429489390176L);
            break;
        case 0xEA:  /* FLDL2E */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 1.442695040888963407359924681001892137L);
            break;
        case 0xEB:  /* FLDPI */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 3.141592653589793238462643383279502884L);
            break;
        case 0xEC:  /* FLDLG2 */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 0.301029995663981195213738894724493027L);
            break;
        case 0xED:  /* FLDLN2 */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 0.693147180559945309417232121458176568L);
            break;
        case 0xEE:  /* FLDZ */
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 0.0L);
            break;

        case 0xF0:  /* F2XM1 */
            {
                long double x = fpu_st_get_ld(emu, 0);
                if (x == 0.0L)
                    break;
                fpu_st_set_ld(emu, 0, expm1l(0.693147180559945309417232121458176568L * x));
            }
            break;
        case 0xF1:  /* FYL2X */
            fpu_st_set_ld(emu, 1, fpu_st_get_ld(emu, 1) * log2l(fpu_st_get_ld(emu, 0)));
            fpu_do_pop(emu);
            break;
        case 0xF2:  /* FPTAN */
            oldround = fpu_setround(emu);
            fpu_st_set_ld(emu, 0, tanl(fpu_st_get_ld(emu, 0)));
            fesetround(oldround);
            fpu_do_push(emu);
            fpu_st_set_ld_exact(emu, 0, 1.0L);
            emu->sw.f.F87_C2 = 0;
            break;
        case 0xF3:  /* FPATAN */
            oldround = fpu_setround(emu);
            fpu_st_set_ld(emu, 1, atan2l(fpu_st_get_ld(emu, 1), fpu_st_get_ld(emu, 0)));
            fesetround(oldround);
            fpu_do_pop(emu);
            break;
        case 0xF4:  /* FXTRACT */
            {
                fpu_do_push(emu);
                long double v = fpu_st_get_ld(emu, 1);
                if (isnan(v)) {
                    fpu_st_set_ld(emu, 0, v);
                } else if (isinf(v)) {
                    fpu_st_set_ld(emu, 0, v);
                    fpu_st_set_ld(emu, 1, INFINITY);
                } else if (v == 0.0L) {
                    fpu_st_set_ld(emu, 0, v);
                    fpu_st_set_ld(emu, 1, -INFINITY);
                } else {
                    int e = 0;
                    long double m = frexpl(v, &e) * 2.0L;
                    fpu_st_set_ld(emu, 0, m);
                    fpu_st_set_ld(emu, 1, (long double)(e - 1));
                }
            }
            break;

        case 0xF5:  /* FPREM1 */
            {
                long double x = fpu_st_get_ld(emu, 0), y = fpu_st_get_ld(emu, 1);
                int q = 0;
                if (isnan(x) || isnan(y)) {
                    fpu_st_set_ld(emu, 0, isnan(x) ? x : y);
                } else if (isinf(x) || y == 0.0L) {
#if !defined(_WIN32) && !defined(__MINGW32__)
                    feraiseexcept(FE_INVALID);
#endif
                    fpu_st_set_indefinite(emu, 0);
                } else {
                    fpu_st_set_ld(emu, 0, remquol(x, y, &q));
                }
                q &= 7;
                emu->sw.f.F87_C2 = 0;
                emu->sw.f.F87_C1 = q & 1;
                emu->sw.f.F87_C3 = (q >> 1) & 1;
                emu->sw.f.F87_C0 = (q >> 2) & 1;
            }
            break;
        case 0xF6:  /* FDECSTP */
            emu->top = (emu->top - 1) & 7;
            emu->fpu_tags = (uint16_t)((emu->fpu_tags << 2) | (emu->fpu_tags >> 14));
            emu->sw.f.F87_C1 = 0;
            break;
        case 0xF7:  /* FINCSTP */
            emu->top = (emu->top + 1) & 7;
            emu->fpu_tags = (uint16_t)((emu->fpu_tags >> 2) | (emu->fpu_tags << 14));
            emu->sw.f.F87_C1 = 0;
            break;
        case 0xF8:  /* FPREM */
            {
                int go = 1;
                if(fpu_st_get_ld(emu, 0) != 0.0L && fpu_ld80_raw_valid(emu, 0) && fpu_ld80_raw_valid(emu, 1)) {
                    // try a full precision fpre alternative
                    if(full_ld_fprem(emu))
                        go = 0;
                }
                if(go) {
                    long double x = fpu_st_get_ld(emu, 0), y = fpu_st_get_ld(emu, 1);
                    int64_t q = 0;
                    if (isnan(x) || isnan(y)) {
                        fpu_st_set_ld(emu, 0, isnan(x) ? x : y);
                        q = 0;
                    } else if (isinf(x) || y == 0.0L) {
#if !defined(_WIN32) && !defined(__MINGW32__)
                        feraiseexcept(FE_INVALID);
#endif
                        fpu_st_set_indefinite(emu, 0);
                        q = 0;
                    } else {
                        fpu_st_set_ld(emu, 0, fmodl(x, y));
                        q = (int64_t)truncl(x / y);
                    }
                    q &= 7;
                    emu->sw.f.F87_C2 = 0;
                    emu->sw.f.F87_C1 = q & 1;
                    emu->sw.f.F87_C3 = (q >> 1) & 1;
                    emu->sw.f.F87_C0 = (q >> 2) & 1;
                }
            }
            break;
        case 0xF9:  /* FYL2XP1 */
            fpu_st_set_ld(emu, 1, (fpu_st_get_ld(emu, 1) * log1pl(fpu_st_get_ld(emu, 0))) / 0.693147180559945309417232121458176568L);
            fpu_do_pop(emu);
            break;
        case 0xFA:  /* FSQRT */
            oldround = fpu_setround(emu);
            {
                long double v = fpu_st_get_ld(emu, 0);
                if (isnan(v))
                    fpu_st_set_ld(emu, 0, v);
                else if (v < 0.0L)
                    fpu_st_set_indefinite(emu, 0);
                else
                    fpu_st_set_ld(emu, 0, sqrtl(v));
            }
            fesetround(oldround);
            break;
        case 0xFB:  /* FSINCOS */
            {
                fpu_do_push(emu);
                oldround = fpu_setround(emu);
                long double x = fpu_st_get_ld(emu, 1);
                long double sv = sinl(x), cv = cosl(x);
                fpu_st_set_ld(emu, 1, sv);
                fpu_st_set_ld(emu, 0, cv);
                fesetround(oldround);
                emu->sw.f.F87_C2 = 0;
            }
            break;
        case 0xFC:  /* FRNDINT */
            fpu_st_set_ld(emu, 0, fpu_round_ld(emu, fpu_st_get_ld(emu, 0)));
            break;
        case 0xFD:  /* FSCALE */
            oldround = fpu_setround(emu);
            fpu_st_set_ld(emu, 0, fpu_fscale_ld(fpu_st_get_ld(emu, 0), fpu_st_get_ld(emu, 1)));
            fesetround(oldround);
            break;
        case 0xFE:  /* FSIN */
            oldround = fpu_setround(emu);
            fpu_st_set_ld(emu, 0, sinl(fpu_st_get_ld(emu, 0)));
            fesetround(oldround);
            emu->sw.f.F87_C2 = 0;
            break;
        case 0xFF:  /* FCOS */
            oldround = fpu_setround(emu);
            fpu_st_set_ld(emu, 0, cosl(fpu_st_get_ld(emu, 0)));
            fesetround(oldround);
            emu->sw.f.F87_C2 = 0;
            break;


        default:
            return 0;
    } else
        switch((nextop>>3)&7) {
            case 0:     /* FLD ST0, Ed float */
                GETE4(0);
                fpu_do_push(emu);
                fpu_st_set_ld_exact(emu, 0, fpu_quiet_nan(fpu_from_float(*(float*)ED)));
                break;
            case 2:     /* FST Ed, ST0 */
                GETE4(0);
                oldround = fpu_setround(emu);
                *(float*)ED = (float)fpu_st_get_ld(emu, 0);
                fesetround(oldround);
                break;
            case 3:     /* FSTP Ed, ST0 */
                GETE4(0);
                oldround = fpu_setround(emu);
                *(float*)ED = (float)fpu_st_get_ld(emu, 0);
                fesetround(oldround);
                fpu_do_pop(emu);
                break;
            case 4:     /* FLDENV m */
                // warning, incomplete
                _GETED(0);
                fpu_loadenv(emu, (char*)ED, 0);
                break;
            case 5:     /* FLDCW Ew */
                GETEW(0);
                emu->cw.x16 = EW->word[0];
                // do something with cw?
                break;
            case 6:     /* FNSTENV m */
                // warning, incomplete
                GETE8(0);
                fpu_savenv(emu, (char*)ED, 0);
                // intruction pointer: 48bits
                // data (operand) pointer: 48bits
                // last opcode: 11bits save: 16bits restaured (1st and 2nd opcode only)
                break;
            case 7: /* FNSTCW Ew */
                GETEW(0);
                EW->word[0] = emu->cw.x16;
                break;
            default:
                return 0;
        }
    return addr;
}

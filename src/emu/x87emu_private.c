// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <fenv.h>
#include <inttypes.h>

#include "debug.h"
#include "x64emu_private.h"
#include "x87emu_private.h"
#include "bitutils.h"
//#include "x64run_private.h"

void fpu_do_free(x64emu_t* emu, int i)
{
    fpu_ld80_clear(emu, i);
    emu->fpu_tags |= 0b11 << (i*2);   // empty
    // check if all empty
    if(emu->fpu_tags != TAGS_EMPTY)
        return;
    emu->fpu_stack = 0;
}

void reset_fpu(x64emu_t* emu)
{
    memset(emu->x87, 0, sizeof(emu->x87));
    memset(emu->fpu_ld, 0, sizeof(emu->fpu_ld));
    memset(emu->fpu_ll, 0, sizeof(emu->fpu_ll));
    emu->top = 0;
    for(int i=0; i<8; ++i) {
        fpu_ld80_clear(emu, i);
        fpu_ll_clear(emu, i);
    }
    emu->cw.x16 = 0x37F;
    emu->sw.x16 = 0x0000;
    emu->fpu_ip = 0;
    emu->fpu_stack = 0;
    emu->fpu_tags = TAGS_EMPTY;
}

void fpu_fbst(x64emu_t* emu, uint8_t* d) {
    uint64_t tmp = 0;
    long double lv = fpu_st_get_ld(emu, 0);
    uint8_t sign = signbit(lv) ? 0x80 : 0x00;
    long double v = fpu_round_ld(emu, lv);
    if (isfinite(v))
        tmp = (uint64_t)llabs((int64_t)v);
    memset(d, 0, 10);
    for (int i = 0; i < 9 && tmp; ++i) {
        uint8_t digit = tmp % 100;
        d[i] = ((digit / 10) << 4) | (digit % 10);
        tmp /= 100;
    }
    d[9] = sign;
}

void fpu_fbld(x64emu_t* emu, uint8_t* s) {
    uint8_t p;
    long double tmp = 0.0L;
    long double m = 1.0L;
    for (int i=0; i<9; ++i) {
        p =*(s++);
        tmp += m * (p&0x0f);
        m *= 10.0L;
        tmp += m * ((p>>4)&0x0f);
        m *= 10.0L;
    }
    p = *(s++);
    if(p&0x80)
        tmp = -tmp;
    fpu_st_set_ld_exact(emu, 0, tmp);
}


#define FPU_t mmx87_regs_t
#define BIAS80 16383
#define BIAS64 1023

static uint64_t fpu_read_le64_bytes(const unsigned char* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}

static uint16_t fpu_read_le16_bytes(const unsigned char* p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static longdouble_t fpu_raw_from_bytes(const void* raw)
{
    const unsigned char* p = (const unsigned char*)raw;
    longdouble_t out;
    out.l.lower = fpu_read_le64_bytes(p);
    out.l.upper = fpu_read_le16_bytes(p + 8);
    return out;
}
// MinGW/wowbox64 builds may lack feraiseexcept; make it a no-op there.
static inline void box64_feraise(int flags)
{
#if defined(_WIN32) || defined(__MINGW32__)
    (void)flags;
#else
    feraiseexcept(flags);
#endif
}
// long double (80bits) -> double (64bits)
void LD2D(void* ld, void* d)
{
    if(BOX64ENV(x87_no80bits)) {
        *(uint64_t*)d = *(uint64_t*)ld;
        return;
    }
    FPU_t result;
    #pragma pack(push, 1)
    struct {
        FPU_t f;
        int16_t b;
    } val;
    #pragma pack(pop)
    #if 1
    memcpy(&val, ld, 10);
    #else
    val.f.ud[0] = *(uint32_t*)ld;
    val.f.ud[1] = *(uint32_t*)(char*)(ld+4);
    val.b  = *(int16_t*)((char*)ld+8);
    #endif
    // do specific value first (0, infinite...)
    // bit 63 is "integer part"
    if((uint32_t)(val.b&0x7fff)==0x7fff) {
        // infinity and nans
        int t = (val.f.q&0x7fffffffffffffffLL)?0:1;
        if(t) {    // infinite
            result.ud[1] = (val.b>>4) << 20;
            result.ud[0] = 0;
        } else {      // NaN
            result.ud[1] = (val.b>>4) << 20 | ((val.f.q>>(63-20))&0x000fffff);
            result.ud[0] = (val.f.q>>(63-56))&0xffffffff;
            if(!(result.q&0x000fffffffffffffLL))
                result.q |= 1;
        }
        *(uint64_t*)d = result.q;
        return;
    }
    int32_t exp64 = (((uint32_t)(val.b&0x7fff) - BIAS80) + BIAS64);
    int32_t exp64final = exp64&0x7ff;
    if(((uint32_t)(val.b&0x7fff)==0) || (exp64<-(BIAS64+52))) {
        //if(val.f.q==0)
        // zero
        //if(val.f.q!=0)
        // denormal, but that's to small value for double
        uint64_t r = (val.b&0x8000)?0x8000000000000000LL:0LL;
        *(uint64_t*)d = r;
        if(val.f.q)
            box64_feraise(FE_UNDERFLOW | FE_INEXACT);
        return;
    }

    if(exp64<=0 && val.f.q) {
        // try to see if it can be a denormal
        int shift_amount = (64-52)-exp64;   // mantissa size difference, and exp64 is negative
        uint64_t r = 0;
        if(val.b&0x8000)
            r |= 0x8000000000000000L;
        if (shift_amount >= 64) {
            *(uint64_t*)d = r;
            box64_feraise(FE_UNDERFLOW | FE_INEXACT);
            return;
        }
        // track discarded bits to decide inexact/underflow
        uint64_t lost = val.f.q & ((1ULL << shift_amount) - 1ULL);
        r |= val.f.q >> shift_amount;
        *(uint64_t*)d = r;
        if(lost)
            box64_feraise(FE_UNDERFLOW | FE_INEXACT);
        return;

    }

    if(exp64>=0x7ff) {
        // to big value...
        result.d = HUGE_VAL;
        if(val.b&0x8000)
            result.ud[1] |= 0x80000000;
        *(uint64_t*)d = result.q;
        box64_feraise(FE_OVERFLOW | FE_INEXACT);
        return;
    }

    uint64_t mant64 = (val.f.q >> 11) & 0xfffffffffffffL;
    uint32_t sign = (val.b&0x8000)?1:0;
    result.q = mant64;
    result.ud[1] |= (sign <<31)|((exp64final&0x7ff) << 20);

    *(uint64_t*)d = result.q;
}

// double (64bits) -> long double (80bits)
void D2LD(void* d, void* ld)
{
    if(BOX64ENV(x87_no80bits)) {
        *(uint64_t*)ld = *(uint64_t*)d;
        return;
    }
    #pragma pack(push, 1)
    struct {
        FPU_t f;
        int16_t b;
    } val;
    #pragma pack(pop)
    FPU_t s;
    s.q = *(uint64_t*)d;   // use memcpy to avoid risk of Bus Error?
    // do special value first
    if((s.q&0x7fffffffffffffffL)==0) {
        // zero...
        val.f.q = 0;
        val.b = (s.ud[1]&0x80000000)?0x8000:0;
        memcpy(ld, &val, 10);
        return;
    }

    int32_t sign80 = (s.ud[1]&0x80000000)?1:0;
    int32_t exp80 =  s.ud[1]&0x7ff00000;
    int32_t exp80final = (exp80>>20);
    uint64_t mant80 = s.q&0x000fffffffffffffL;
    uint64_t mant80final = (mant80 << 11);
    if(exp80final==0x7ff) {
        // NaN and Infinite
        exp80final = 0x7fff;
        if(mant80==0x0)
            mant80final = 0x8000000000000000L; //infinity
        else
            mant80final |= 0x8000000000000000L; //(quiet)NaN
    } else {
        if(exp80!=0){
            mant80final |= 0x8000000000000000L;
            exp80final += (BIAS80 - BIAS64);
        } else {
            // denormals -> normal (the case of 0 has been dealt with already)
            exp80final = BIAS80-BIAS64+1;
            int one = __builtin_clzll(mant80final);
            exp80final -= one;
            mant80final<<=one;
        }
    }
    val.b = ((int16_t)(sign80)<<15)| (int16_t)(exp80final);
    val.f.q = mant80final;
    memcpy(ld, &val, 10);
    /*memcpy(ld, &f.ll, 8);
    memcpy((char*)ld + 8, &val.b, 2);*/
}

// Decode an x87 80-bit extended value into the host long double format.
// On hosts where long double is binary128 this preserves all 64 significand
// bits (and more) for emulation of x87 arithmetic.
long double fpu_ld80_to_ld(const longdouble_t* ld)
{
    uint64_t lower = ld->l.lower;
    uint16_t upper = ld->l.upper;
    int sign = upper >> 15;
    int exp = upper & 0x7fff;
    if (exp == 0x7fff) {
        if (lower == 0x8000000000000000ULL)
            return sign ? -INFINITY : INFINITY;
        return sign ? -NAN : NAN;
    }
    if (!lower && !exp)
        return sign ? -0.0L : 0.0L;
    long double m = (long double)lower;
    int e = exp ? exp : 1;
    long double v = ldexpl(m, e - BIAS80 - 63);
    return sign ? -v : v;
}

static int fpu_ld80_precision_bits(x64emu_t* emu)
{
    switch (emu->cw.f.C87_PC) {
        case 0: return 24;
        case 2: return 53;
        default: return 64;
    }
}

static int fpu_ld80_should_round_up(long double frac, uint64_t mant, int neg, int rounding)
{
    if (frac == 0.0L)
        return 0;
    switch (rounding) {
        case ROUND_Nearest:
            if (frac > 0.5L)
                return 1;
            if (frac < 0.5L)
                return 0;
            return (int)(mant & 1);
        case ROUND_Down:
            return neg;
        case ROUND_Up:
            return !neg;
        case ROUND_Chop:
        default:
            return 0;
    }
}

static void fpu_ld80_encode(longdouble_t* out, long double v, int rounding, int precision)
{
    int neg = signbit(v) ? 1 : 0;
    uint16_t sign = neg ? 0x8000 : 0;
    if (isnan(v)) {
        out->l.lower = 0xC000000000000000ULL;
        out->l.upper = sign | 0x7fff;
        return;
    }
    if (isinf(v)) {
        out->l.lower = 0x8000000000000000ULL;
        out->l.upper = sign | 0x7fff;
        return;
    }
    long double av = fabsl(v);
    if (av == 0.0L) {
        out->l.lower = 0;
        out->l.upper = sign;
        return;
    }

    int e = 0;
    long double frac = frexpl(av, &e);
    int unbiased = e - 1;
    int p = precision;
    if (p < 24) p = 24;
    if (p > 64) p = 64;

    int biased = unbiased + BIAS80;
    if (biased <= 0) {
        // Subnormal x87 value: units of 2^-16445 (2^(1-BIAS80-63)).
        long double scaled = ldexpl(av, BIAS80 + 62);
        long double lo = floorl(scaled);
        uint64_t mant = 0;
        if (lo >= 18446744073709551616.0L)
            mant = UINT64_MAX;
        else
            mant = (uint64_t)lo;
        if (fpu_ld80_should_round_up(scaled - lo, mant, neg, rounding)) {
            if (mant != UINT64_MAX)
                ++mant;
        }
        if (mant == 0) {
            out->l.lower = 0;
            out->l.upper = sign;
        } else if (mant < (1ULL << 63)) {
            out->l.lower = mant;
            out->l.upper = sign;
        } else {
            out->l.lower = (1ULL << 63);
            out->l.upper = sign | 1;
        }
        return;
    }

    long double scaled = ldexpl(frac, p);
    long double lo = floorl(scaled);
    uint64_t mant;
    if (lo >= 18446744073709551616.0L)
        mant = UINT64_MAX;
    else
        mant = (uint64_t)lo;
    uint64_t maxmant = (p == 64) ? UINT64_MAX : ((1ULL << p) - 1);
    if (fpu_ld80_should_round_up(scaled - lo, mant, neg, rounding)) {
        if (mant == maxmant) {
            mant = 1ULL << (p - 1);
            ++unbiased;
            biased = unbiased + BIAS80;
        } else {
            ++mant;
        }
    }
    if (biased >= 0x7fff) {
        out->l.lower = 0x8000000000000000ULL;
        out->l.upper = sign | 0x7fff;
        return;
    }
    if (biased <= 0) {
        // Rounding at min-normal boundary fell back into subnormal range.
        long double scaled_sub = ldexpl(av, BIAS80 + 62);
        long double lo_sub = floorl(scaled_sub);
        uint64_t msub = (lo_sub >= 18446744073709551616.0L) ? UINT64_MAX : (uint64_t)lo_sub;
        if (fpu_ld80_should_round_up(scaled_sub - lo_sub, msub, neg, rounding) && msub != UINT64_MAX)
            ++msub;
        out->l.lower = msub;
        out->l.upper = sign;
        return;
    }
    if (p < 64)
        mant <<= (64 - p);
    out->l.lower = mant;
    out->l.upper = sign | (uint16_t)biased;
}

#ifdef HAVE_LD80BITS
/* Numeric conversion between packed x87 80-bit fields and host long double.
 * This deliberately does not inspect/assume host long double byte layout or
 * padding: values are converted through standard math/scaling primitives.
 * Host long double NaNs become canonical x87 qNaN payloads on this path. */
static long double fpu_raw_to_host_ld(const longdouble_t* raw)
{
    return fpu_ld80_to_ld(raw);
}

static void fpu_host_ld_to_raw(longdouble_t* raw, long double v)
{
    if (isnan(v)) {
        raw->l.lower = 0xC000000000000000ULL;
        raw->l.upper = (uint16_t)((signbit(v) ? 0x8000u : 0u) | 0x7FFFu);
        return;
    }
    if (isinf(v)) {
        raw->l.lower = 0x8000000000000000ULL;
        raw->l.upper = (uint16_t)((signbit(v) ? 0x8000u : 0u) | 0x7FFFu);
        return;
    }
    fpu_ld80_encode(raw, v, ROUND_Nearest, 64);
}
#endif

long double fpu_st_get_ld(x64emu_t* emu, int i)
{
#ifdef HAVE_LD80BITS
    if (fpu_ld80_raw_valid(emu, i))
        return STld(i).ld;
    return (long double)ST(i).d;
#else
    if (BOX64ENV(x87_no80bits))
        return (long double)ST(i).d;
    if (fpu_ld80_raw_valid(emu, i))
        return fpu_ld80_to_ld(&STld(i).ld);
    return (long double)ST(i).d;
#endif
}

void fpu_st_get_raw(x64emu_t* emu, int i, longdouble_t* raw)
{
    memset(raw, 0, sizeof(*raw));
#ifdef HAVE_LD80BITS
    if (fpu_ld80_raw_valid(emu, i)) {
        fpu_host_ld_to_raw(raw, STld(i).ld);
        return;
    }
    fpu_host_ld_to_raw(raw, (long double)ST(i).d);
#else
    if (fpu_ld80_raw_valid(emu, i)) {
        raw->l.lower = STld(i).ld.l.lower;
        raw->l.upper = STld(i).ld.l.upper;
        return;
    }
    D2LD(&ST(i).d, raw);
#endif
}

void fpu_st_set_ld(x64emu_t* emu, int i, long double v)
{
#ifdef HAVE_LD80BITS
    int precision = fpu_ld80_precision_bits(emu);
    if (!isnan(v) && !isinf(v) && precision < 64) {
        longdouble_t encoded;
        memset(&encoded, 0, sizeof(encoded));
        fpu_ld80_encode(&encoded, v, emu->cw.f.C87_RD, precision);
        STld(i).ld = fpu_raw_to_host_ld(&encoded);
        ST(i).d = (double)STld(i).ld;
    } else {
        STld(i).ld = v;
        ST(i).d = (double)v;
    }
    STld(i).uref = ST(i).q;
#else
    if (BOX64ENV(x87_no80bits)) {
        ST(i).d = (double)v;
        if (!emu->cw.f.C87_PC)
            ST(i).d = fpu_narrow(ST(i).d);
        fpu_ld80_clear(emu, i);
        return;
    }
    fpu_ld80_encode(&STld(i).ld, v, emu->cw.f.C87_RD, fpu_ld80_precision_bits(emu));
    ST(i).d = (double)fpu_ld80_to_ld(&STld(i).ld);
    STld(i).uref = ST(i).q;
#endif
    fpu_ll_clear(emu, i);
}

void fpu_st_set_ld_exact(x64emu_t* emu, int i, long double v)
{
#ifdef HAVE_LD80BITS
    STld(i).ld = v;
    ST(i).d = (double)v;
    STld(i).uref = ST(i).q;
#else
    if (BOX64ENV(x87_no80bits)) {
        ST(i).d = (double)v;
        fpu_ld80_clear(emu, i);
        return;
    }
    fpu_ld80_encode(&STld(i).ld, v, ROUND_Nearest, 64);
    ST(i).d = (double)fpu_ld80_to_ld(&STld(i).ld);
    STld(i).uref = ST(i).q;
#endif
    fpu_ll_clear(emu, i);
}

void fpu_st_set_double(x64emu_t* emu, int i, double v)
{
#ifdef HAVE_LD80BITS
    fpu_st_set_ld_exact(emu, i, (long double)v);
#else
    if (BOX64ENV(x87_no80bits)) {
        ST(i).d = v;
        fpu_ld80_clear(emu, i);
        return;
    }
    longdouble_t raw = {0};
    D2LD(&v, &raw);
    STld(i).ld = raw;
    ST(i).d = v;
    STld(i).uref = ST(i).q;
    fpu_ll_clear(emu, i);
#endif
}

void fpu_st_set_raw(x64emu_t* emu, int i, const void* raw)
{
    longdouble_t tmp = fpu_raw_from_bytes(raw);
#ifdef HAVE_LD80BITS
    STld(i).ld = fpu_raw_to_host_ld(&tmp);
    ST(i).d = (double)STld(i).ld;
#else
    STld(i).ld = tmp;
    if (BOX64ENV(x87_no80bits))
        LD2D(&STld(i), &ST(i).d);
    else
        ST(i).d = (double)fpu_ld80_to_ld(&STld(i).ld);
#endif
    STld(i).uref = ST(i).q;
    fpu_ll_clear(emu, i);
}

void fpu_st_set_indefinite(x64emu_t* emu, int i)
{
#ifdef HAVE_LD80BITS
    longdouble_t raw;
    raw.l.lower = 0xC000000000000000ULL;
    raw.l.upper = 0xFFFF;
    ST(i).q = X87_REAL_INDEFINITE_DOUBLE;
    STld(i).ld = fpu_raw_to_host_ld(&raw);
#else
    ST(i).q = X87_REAL_INDEFINITE_DOUBLE;
    STld(i).ld.l.lower = 0xC000000000000000ULL;
    STld(i).ld.l.upper = 0xFFFF;
#endif
    STld(i).uref = ST(i).q;
    fpu_ll_clear(emu, i);
}

long double fpu_round_ld(x64emu_t* emu, long double d)
{
    if (!isfinite(d))
        return d;
    switch (emu->cw.f.C87_RD) {
        case ROUND_Nearest: {
            int round = fegetround();
            fesetround(FE_TONEAREST);
            long double res = nearbyintl(d);
            fesetround(round);
            return res;
        }
        case ROUND_Down:
            return floorl(d);
        case ROUND_Up:
            return ceill(d);
        case ROUND_Chop:
        default:
            return truncl(d);
    }
}

long double fpu_fscale_ld(long double a, long double b)
{
    if (isnan(a) || isnan(b))
        return isnan(a) ? a : b;
    if (isinf(b)) {
        if (b > 0) {
            if (a == 0.0L)
                return -NAN;
            return copysignl(INFINITY, a);
        }
        if (isinf(a))
            return -NAN;
        return copysignl(0.0L, a);
    }
    if (a == 0.0L || isinf(a))
        return a;
    if (b > INT32_MAX)
        b = INT32_MAX;
    else if (b < INT32_MIN)
        b = INT32_MIN;
    return ldexpl(a, (int)b);
}

void fpu_fcom_ld(x64emu_t* emu, long double b)
{
    long double a = fpu_st_get_ld(emu, 0);
    emu->sw.f.F87_C1 = 0;
    if (isnan(a) || isnan(b)) {
        emu->sw.f.F87_C0 = 1;
        emu->sw.f.F87_C2 = 1;
        emu->sw.f.F87_C3 = 1;
    } else if (a > b) {
        emu->sw.f.F87_C0 = 0;
        emu->sw.f.F87_C2 = 0;
        emu->sw.f.F87_C3 = 0;
    } else if (a < b) {
        emu->sw.f.F87_C0 = 1;
        emu->sw.f.F87_C2 = 0;
        emu->sw.f.F87_C3 = 0;
    } else {
        emu->sw.f.F87_C0 = 0;
        emu->sw.f.F87_C2 = 0;
        emu->sw.f.F87_C3 = 1;
    }
}

void fpu_fcom_st(x64emu_t* emu, int i)
{
    fpu_fcom_ld(emu, fpu_st_get_ld(emu, i));
}

void fpu_fcomi_st(x64emu_t* emu, int i)
{
#ifndef HAVE_LD80BITS
    if (fpu_fcomi_ld80(emu, i))
        return;
#endif
    long double a = fpu_st_get_ld(emu, 0);
    long double b = fpu_st_get_ld(emu, i);
    RESET_FLAGS(emu);
    CLEAR_FLAG(F_AF);
    CLEAR_FLAG(F_OF);
    CLEAR_FLAG(F_SF);
    emu->sw.f.F87_C1 = 0;
    if (isnan(a) || isnan(b)) {
        SET_FLAG(F_CF);
        SET_FLAG(F_PF);
        SET_FLAG(F_ZF);
    } else if (a > b) {
        CLEAR_FLAG(F_CF);
        CLEAR_FLAG(F_PF);
        CLEAR_FLAG(F_ZF);
    } else if (a < b) {
        SET_FLAG(F_CF);
        CLEAR_FLAG(F_PF);
        CLEAR_FLAG(F_ZF);
    } else {
        CLEAR_FLAG(F_CF);
        CLEAR_FLAG(F_PF);
        SET_FLAG(F_ZF);
    }
}

double FromLD(void* ld)
{
    if(BOX64ENV(x87_no80bits))
        return *(double*)ld;
    double ret; // cannot add = 0; it break factorio (issue when calling fmodl)
    LD2D(ld, &ret);
    return ret;
}

#ifndef HAVE_LD80BITS
long double LD2localLD(void* ld)
{
    if (BOX64ENV(x87_no80bits))
        return *(double*)ld;
    longdouble_t raw;
    memcpy(&raw, ld, sizeof(raw));
    return fpu_ld80_to_ld(&raw);
}
#else
long double LD2localLD(void* ld)
{
    return *(long double*)ld;
}
#endif

const char* PrintLD(void* ld, const char* prefix)
{
    longdouble_t val = fpu_raw_from_bytes(ld);
    static char buf[64];
    snprintf(buf, sizeof(buf), "%s%04x %016" PRIx64 "", prefix?prefix:"", val.l.upper, val.l.lower);
    return buf;
}

int full_ld_fprem(x64emu_t* emu)
{
    longdouble_t a;
    longdouble_t b;
    fpu_st_get_raw(emu, 0, &a);
    fpu_st_get_raw(emu, 1, &b);
    if((a.l.upper&0x8000) || (b.l.upper&0x8000))
        return 0;   // one value is negative, abort (not that if both values are engative, it should be doable, but not handled for now)
    if((a.l.upper==0x7fff) || (b.l.upper==0x7fff))
        return 0;   // one value is inf or nan, abort
    if(!a.l.upper || !b.l.upper)
        return 0;   // one value is denormal, abort
    if((a.l.upper<BIAS80) || (b.l.upper<BIAS80) ||  (a.l.upper>=b.l.upper))
        return 0;   // only case corectly computed is when a mod b = a becasue b is bigger than a, and the value is big already
    //ST0 will not change in that case...
    emu->sw.f.F87_C2 = 0;
    emu->sw.f.F87_C1 = a.l.lower & 1;
    emu->sw.f.F87_C3 = (a.l.lower >> 1) & 1;
    emu->sw.f.F87_C0 = (a.l.lower >> 2) & 1;
    return 1;
}

void fpu_loadenv(x64emu_t* emu, char* p, int b16)
{
    if(b16) {
        uint16_t* p16 = (uint16_t*)p;
        emu->cw.x16 = *p16++;
        emu->sw.x16 = *p16++;
        // tagword: 2bits*8
        // tags... (only full = 0b11 / free = 0b00)
        emu->fpu_tags = *(p16++);
        if (BOX64ENV(x87fip))
            emu->fpu_ip = *p16;
        // data (operand) pointer: 16bits
        // last opcode: 11bits save: 16bits restaured (1st and 2nd opcode only)
    } else {
        uint32_t* p32 = (uint32_t*)p;
        emu->cw.x16 = *p32++;
        emu->sw.x16 = *p32++;
        // tagword: 2bits*8
        // tags... (only free = 0b11 / full = 0b00)
        emu->fpu_tags = *(p32++);
        if (BOX64ENV(x87fip))
            emu->fpu_ip = *p32;
        // data (operand) pointer: 16bits
        // last opcode: 11bits save: 16bits restaured (1st and 2nd opcode only)
    }
    emu->top = emu->sw.f.F87_TOP;
}

void fpu_savenv(x64emu_t* emu, char* p, int b16)
{
    emu->sw.f.F87_TOP = emu->top&7;
    if(b16) {
        uint16_t* p16 = (uint16_t*)p;
        *p16++ = emu->cw.x16;
        *p16++ = emu->sw.x16;
        // tagword: 2bits*8
        // tags...
        *p16++ = emu->fpu_tags;
        if (BOX64ENV(x87fip))
            *p16 = emu->fpu_ip;
    } else {
        uint32_t* p32 = (uint32_t*)p;
        *p32++ = emu->cw.x16;
        *p32++ = emu->sw.x16;
        // tagword: 2bits*8
        // tags...
        *p32++ = emu->fpu_tags;
        if (BOX64ENV(x87fip))
            *p32 = emu->fpu_ip;
    }
    // other stuff are not pushed....
}

// this is the 64bits version (slightly different than the 32bits!)
typedef struct xsave32_s {
    uint16_t ControlWord;        /* 000 */
    uint16_t StatusWord;         /* 002 */
    uint8_t  TagWord;            /* 004 */
    uint8_t  Reserved1;          /* 005 */
    uint16_t ErrorOpcode;        /* 006 */
    uint32_t ErrorOffset;        /* 008 */
    uint16_t ErrorSelector;      /* 00c */
    uint16_t Reserved2;          /* 00e */
    uint32_t DataOffset;         /* 010 */
    uint16_t DataSelector;       /* 014 */
    uint16_t Reserved3;          /* 016 */
    uint32_t MxCsr;              /* 018 */
    uint32_t MxCsr_Mask;         /* 01c */
    sse_regs_t FloatRegisters[8];/* 020 */  // fpu/mmx are store in 128bits here
    sse_regs_t XmmRegisters[8];  /* 0a0 */
    uint8_t  Reserved4[56*4];    /* 120 */
} xsave32_t;
typedef struct xsave64_s {
    uint16_t ControlWord;        /* 000 */
    uint16_t StatusWord;         /* 002 */
    uint8_t  TagWord;            /* 004 */
    uint8_t  Reserved1;          /* 005 */
    uint16_t ErrorOpcode;        /* 006 */
    uint64_t ErrorOffset;        /* 008 */
    uint64_t DataOffset;         /* 010 */
    uint32_t MxCsr;              /* 018 */
    uint32_t MxCsr_Mask;         /* 01c */
    sse_regs_t FloatRegisters[8];/* 020 */  // fpu/mmx are store in 128bits here
    sse_regs_t XmmRegisters[16]; /* 0a0 */
    uint8_t  Reserved4[96];      /* 1a0 */
} xsave64_t;

void fpu_fxsave32(x64emu_t* emu, void* ed)
{
    xsave32_t *p = (xsave32_t*)ed;
    // should save flags & all
    int top = emu->top&7;
    int stack = 8-top;
    if(emu->fpu_tags == TAGS_EMPTY)
        stack = 0;
    emu->sw.f.F87_TOP = top;
    p->ControlWord = emu->cw.x16;
    p->StatusWord = emu->sw.x16;
    p->MxCsr = emu->mxcsr.x32;
    uint8_t tags = 0;
    for (int i=0; i<8; ++i)
        tags |= (((emu->fpu_tags>>(i*2))&0b11)?0:1)<<i;
    p->TagWord = tags;
    p->ErrorOpcode = 0;
    p->ErrorOffset = BOX64ENV(x87fip) ? emu->fpu_ip : 0;
    p->ErrorSelector = 0;
    p->DataOffset = 0;
    p->DataSelector = 0;
    // copy FPU/MMX regs...
    for(int i=0; i<8; ++i)
        memcpy(&p->FloatRegisters[i].q[0], (i<stack)?&ST(i):&emu->mmx[i], sizeof(mmx87_regs_t));
    // copy SSE regs
    for(int i=0; i<8; ++i)
        memcpy(&p->XmmRegisters[i], getXMM(emu, i), sizeof(sse_regs_t));
}

void fpu_fxsave64(x64emu_t* emu, void* ed)
{
    // the subtelties of the REX.W are not handled in fxsave64/fxrstor64
    xsave64_t *p = (xsave64_t*)ed;
    // should save flags & all
    int top = emu->top&7;
    int stack = 8-top;
    if(emu->fpu_tags == TAGS_EMPTY)
        stack = 0;
    emu->sw.f.F87_TOP = top;
    p->ControlWord = emu->cw.x16;
    p->StatusWord = emu->sw.x16;
    p->MxCsr = emu->mxcsr.x32;
    uint8_t tags = 0;
    for (int i=0; i<8; ++i)
        tags |= (((emu->fpu_tags>>(i*2))&0b11)?0:1)<<i;
    p->TagWord = tags;
    p->ErrorOpcode = 0;
    p->ErrorOffset = 0;
    p->DataOffset = 0;
    // copy FPU/MMX regs...
    for(int i=0; i<8; ++i)
        memcpy(&p->FloatRegisters[i].q[0], (i<stack)?&ST(i):&emu->mmx[i], sizeof(mmx87_regs_t));
    // copy SSE regs
    for(int i=0; i<16; ++i)
        memcpy(&p->XmmRegisters[i], getXMM(emu, i), sizeof(sse_regs_t));
}

void fpu_fxrstor32(x64emu_t* emu, void* ed)
{
    xsave32_t *p = (xsave32_t*)ed;
    if (BOX64ENV(x87fip))
        emu->fpu_ip = p->ErrorOffset;
    emu->cw.x16 = p->ControlWord;
    emu->sw.x16 = p->StatusWord;
    emu->mxcsr.x32 = p->MxCsr;
    if(BOX64ENV(sse_flushto0))
        applyFlushTo0(emu);
    emu->top = emu->sw.f.F87_TOP;
    uint8_t tags = p->TagWord;
    emu->fpu_tags = 0;
    for (int i=0; i<8; ++i)
        emu->fpu_tags |= (((tags>>i)&1)?0:0b11)<<(i*2);
    int top = emu->top&7;
    int stack = 8-top;
    if(emu->fpu_tags == TAGS_EMPTY)
        stack = 0;
    // copy back MMX regs...
    for(int i=0; i<8; ++i)
        memcpy((i<stack)?&ST(i):&emu->mmx[i], &p->FloatRegisters[i].q[0], sizeof(mmx87_regs_t));
    // copy SSE regs
    for(int i=0; i<8; ++i)
        memcpy(getXMM(emu, i), &p->XmmRegisters[i], sizeof(sse_regs_t));
}

void fpu_fxrstor64(x64emu_t* emu, void* ed)
{
    // the subtelties of the REX.W are not handled in fxsave64/fxrstor64
    xsave64_t *p = (xsave64_t*)ed;
    emu->cw.x16 = p->ControlWord;
    emu->sw.x16 = p->StatusWord;
    emu->mxcsr.x32 = p->MxCsr;
    if(BOX64ENV(sse_flushto0))
        applyFlushTo0(emu);
    emu->top = emu->sw.f.F87_TOP;
    uint8_t tags = p->TagWord;
    emu->fpu_tags = 0;
    for(int i=0; i<8; ++i)
        emu->fpu_tags |= (((tags>>i)&1)?0:0b11)<<(i*2);
    int top = emu->top&7;
    int stack = 8-top;
    if(emu->fpu_tags == TAGS_EMPTY)
        stack = 0;
    // copy back MMX regs...
    for(int i=0; i<8; ++i)
        memcpy((i<stack)?&ST(i):&emu->mmx[i], &p->FloatRegisters[i].q[0], sizeof(mmx87_regs_t));
    // copy SSE regs
    for(int i=0; i<16; ++i)
        memcpy(getXMM(emu, i), &p->XmmRegisters[i], sizeof(sse_regs_t));
}

typedef struct xsaveheader_s {
    uint64_t xstate_bv;
    uint64_t xcomp_bv;
    uint8_t  reserved[64-16];
} xsaveheader_t;

static void save_xstate(x64emu_t* emu, void* ed, int is32bits, uint32_t mask, int compacted)
{
    xsave64_t *p = (xsave64_t*)ed;
    xsaveheader_t *h = (xsaveheader_t*)(p+1);
    uint32_t rfbm = mask & 0b111;
    if(compacted) {
        h->xstate_bv = rfbm;
        h->xcomp_bv = (UINT64_C(1) << 63) | rfbm;
    } else {
        h->xstate_bv = (h->xstate_bv & ~(uint64_t)rfbm) | rfbm;
    }
    if(rfbm&0b001) {
        int top = emu->top&7;
        int stack = 8-top;
        if(emu->fpu_tags == TAGS_EMPTY)
            stack = 0;
        emu->sw.f.F87_TOP = top;
        p->ControlWord = emu->cw.x16;
        p->StatusWord = emu->sw.x16;
        uint8_t tags = 0;
        for (int i=0; i<8; ++i)
            tags |= (((emu->fpu_tags>>(i*2))&0b11)?0:1)<<i;
        p->TagWord = tags;
        p->ErrorOpcode = 0;
        p->ErrorOffset = is32bits && BOX64ENV(x87fip) ? emu->fpu_ip : 0;
        p->DataOffset = 0;
        // copy FPU/MMX regs...
        for(int i=0; i<8; ++i)
            memcpy(&p->FloatRegisters[i].q[0], (i<stack)?&ST(i):&emu->mmx[i], sizeof(mmx87_regs_t));
    }
    if((rfbm & 0b010) || (!compacted && (rfbm & 0b100))) {
        p->MxCsr = emu->mxcsr.x32;
    }
    // copy SSE regs
    if(rfbm&0b010) {
        for(int i=0; i<(is32bits?8:16); ++i)
            memcpy(&p->XmmRegisters[i], getXMM(emu, i), sizeof(sse_regs_t));
    }
    if(rfbm&0b100) {
        sse_regs_t* avx = (sse_regs_t*)(h+1);
        for(int i=0; i<(is32bits?8:16); ++i)
            memcpy(&avx[i], getYMM(emu, i), sizeof(sse_regs_t));
    }
}

void fpu_xsave_mask(x64emu_t* emu, void* ed, int is32bits, uint64_t mask)
{
    xsaveheader_t* header = (xsaveheader_t*)((xsave64_t*)ed + 1);
    header->xcomp_bv = 0;
    save_xstate(emu, ed, is32bits, mask, 0);
}

void fpu_xsave(x64emu_t* emu, void* ed, int is32bits)
{
    save_xstate(emu, ed, is32bits, R_EAX, 0);
}

void fpu_xsavec(x64emu_t* emu, void* ed, int is32bits)
{
    save_xstate(emu, ed, is32bits, R_EAX, 1);
}

void fpu_xrstor(x64emu_t* emu, void* ed, int is32bits)
{
    uint64_t mask = R_EAX | (((uint64_t)R_EDX)<<32);
    return fpu_xrstor_mask(emu, ed, is32bits, mask);
}

void fpu_xrstor_mask(x64emu_t* emu, void* ed, int is32bits, uint64_t mask) {
    xsave64_t *p = (xsave64_t*)ed;
    xsaveheader_t *h = (xsaveheader_t*)(p+1);
    int compressed = (h->xcomp_bv>>63);
    uint32_t rfbm = (0b111&mask);
    uint32_t to_restore = rfbm & h->xstate_bv;
    uint32_t to_init = rfbm & ~h->xstate_bv;
    // check componant to restore
    if(to_restore&0b001) {
        if (is32bits && BOX64ENV(x87fip))
            emu->fpu_ip = p->ErrorOffset;
        emu->cw.x16 = p->ControlWord;
        emu->sw.x16 = p->StatusWord;
        emu->top = emu->sw.f.F87_TOP;
        uint8_t tags = p->TagWord;
        emu->fpu_tags = 0;
        for(int i=0; i<8; ++i)
            emu->fpu_tags |= (((tags>>i)&1)?0:0b11)<<(i*2);
        int top = emu->top&7;
        int stack = 8-top;
        if(emu->fpu_tags == TAGS_EMPTY)
            stack = 0;
        // copy back MMX regs...
        for(int i=0; i<8; ++i)
            memcpy((i<stack)?&ST(i):&emu->mmx[i], &p->FloatRegisters[i].q[0], sizeof(mmx87_regs_t));
    } else if(to_init&0b001) {
        reset_fpu(emu);
    }
    if(compressed ? (rfbm & 0b010) : (rfbm & 0b110)) {
        emu->mxcsr.x32 = !compressed || (to_restore & 0b010) ? p->MxCsr : 0x1f80;
        if(BOX64ENV(sse_flushto0))
            applyFlushTo0(emu);
    }
    if(to_restore&0b010) {
        // copy SSE regs
        for(int i=0; i<(is32bits?8:16); ++i)
            memcpy(getXMM(emu, i), &p->XmmRegisters[i], sizeof(sse_regs_t));
    } else if(to_init&0b010) {
        for(int i=0; i<(is32bits?8:16); ++i)
            getXMM(emu, i)->u128 = 0;
    }
    if(to_restore&0b100) {
        // copy AVX upper part of regs
        sse_regs_t* avx = (sse_regs_t*)(h+1);
        for(int i=0; i<(is32bits?8:16); ++i)
            memcpy(getYMM(emu, i), &avx[i], sizeof(sse_regs_t));
    } else if(to_init&0b100) {
        for(int i=0; i<(is32bits?8:16); ++i)
            getYMM(emu, i)->u128 = 0;
    }
}

typedef union f16_s {
    uint16_t u16;
    struct {
        uint16_t fraction:10;
        uint16_t exponant:5;
        uint16_t sign:1;
    };
} f16_t;

typedef union f32_s {
    uint32_t u32;
    struct {
        uint32_t fraction:23;
        uint32_t exponant:8;
        uint32_t sign:1;
    };
} f32_t;

uint32_t cvtf16_32(uint16_t v)
{
    f16_t in = (f16_t)v;
    f32_t ret = {0};
    ret.sign = in.sign;
    ret.fraction = in.fraction<<13;
    if(!in.exponant) {
        ret.exponant = 0;
        if (in.fraction) {
            int8_t s = 23 - (15 - LeadingZeros16(in.fraction));
            ret.exponant = 126 - s;
            ret.fraction = in.fraction << s;
        }
    } else if(in.exponant==0b11111) {
        ret.exponant = 0b11111111;
        if(in.fraction)
            ret.fraction |= (1 << 22);  // SNaN -> QNaN
    } else {
        int e = in.exponant - 15;
        ret.exponant = e + 127;
    }
    return ret.u32;
}
uint16_t cvtf32_16(uint32_t v, uint8_t rounding)
{
    f32_t in = (f32_t)v;
    f16_t ret = {0};
    ret.sign = in.sign;
    rounding&=3;
    if(!in.exponant) {
        // zero and denormals
        ret.exponant = 0;
        if(in.fraction && ((rounding==1 && ret.sign) || ((rounding==2) && !ret.sign)))
            ret.fraction = 1; // rounding artifact
        else
            ret.fraction = 0;   // no way a 32bits denormal is something else the 0 in 16bits
        return ret.u16;
    } else if(in.exponant==0b11111111) {
        // nan and infinites
        ret.exponant = 0b11111;
        ret.fraction = in.fraction >> 13;
        if(in.fraction)
            ret.fraction |= 0b1000000000; // SNaN -> QNaN
        return ret.u16;
    } else {
        // regular numbers
        int e = in.exponant - 127;
        if(e < -14) {
            // result is a half-precision denormal (or zero)
            int shift = -14 - e;
            uint32_t mantissa = (1u << 23) | in.fraction;
            // total right shift to align 24-bit mantissa into 10-bit fraction
            int total_shift = 13 + shift;
            uint16_t fraction;
            int guard, sticky;
            if(total_shift >= 25) {
                fraction = 0;
                guard = 0;
                sticky = 1; // mantissa always nonzero (has implicit bit)
            } else {
                fraction = (mantissa >> total_shift) & 0x3FF;
                guard = (mantissa >> (total_shift - 1)) & 1;
                sticky = (total_shift >= 2) ? ((mantissa & ((1u << (total_shift - 1)) - 1)) ? 1 : 0) : 0;
            }
            switch(rounding) {
                case 0: // nearest even
                    if(guard && (sticky || (fraction & 1)))
                        ++fraction;
                    break;
                case 1: // round down
                    if((guard || sticky) && ret.sign)
                        ++fraction;
                    break;
                case 2: // round up
                    if((guard || sticky) && !ret.sign)
                        ++fraction;
                    break;
                case 3: // truncate
                    break;
            }
            if(fraction >= 0x400) {
                // rounding promoted denormal to smallest normal
                ret.fraction = 0;
                ret.exponant = 1;
            } else {
                ret.fraction = fraction;
                ret.exponant = 0;
            }
        } else {
            // normal result (e >= -14)
            uint16_t f = (in.fraction>>13)|0b10000000000;
            uint16_t r = in.fraction&0b1111111111111;
            switch(rounding) {
                case 0: // nearest even
                    if(r > 0b1000000000000 || (r == 0b1000000000000 && (f & 1)))
                        ++f;
                    break;
                case 1: // round down
                    f += r?ret.sign:0;
                    break;
                case 2: // round up
                    f += r?(1-ret.sign):0;
                    break;
                case 3: // truncate
                    break;
            }
            if(f>0b11111111111) {
                ++e;
                f>>=1;
            }
            if(e>15) {
                if((rounding==1 && !in.sign) || (rounding==2 && in.sign) || (rounding==3)) {
                    f=0b1111111111;
                    e = 15;
                } else {
                    f=0;
                    e = 16;
                }
            } else f&=0b1111111111;
            ret.fraction = f;
            ret.exponant = e+15;
        }
    }

    return ret.u16;
}

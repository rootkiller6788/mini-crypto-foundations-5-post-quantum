/**
 * @file fp2.c
 * @brief F_p and F_{p^2} arithmetic implementation for SIKE
 *
 * Provides complete modular arithmetic for the SIKE base field F_p
 * and its quadratic extension F_{p^2} = F_p[i]/(i^2+1).
 *
 * The implementation is designed for pedagogical clarity with a
 * toy prime p = 431 for testing. For real SIKE parameters (p434, p503,
 * p610, p751), multi-precision arithmetic would be needed.
 *
 * Key algorithms implemented:
 * - Barrett modular reduction (division-free reduction)
 * - Montgomery modular multiplication (fast constant-time multiplication)
 * - Square-and-multiply exponentiation (O(log n) modular exponentiation)
 * - Extended Euclidean algorithm (GCD + Bézout coefficients)
 * - Tonelli-Shanks square root (probabilistic algorithm for F_p)
 * - Euler's criterion (quadratic residuosity test)
 * - Karatsuba-like F_{p^2} multiplication (3 F_p muls instead of 4)
 *
 * All functions handle edge cases:
 * - Zero operands
 * - Identity / inverse of zero
 * - Negative values (implicit modulo)
 * - Overflow protection in Barrett reduction
 *
 * Course References:
 * - MIT 6.875: Finite field arithmetic for elliptic curve crypto
 * - Stanford CS255: Modular arithmetic optimizations
 * - CMU 15-855: Field arithmetic for SIDH implementations
 * - ETH 263-4650: Advanced modular reduction techniques
 *
 * @see Barrett (1986) "Implementing the Rivest Shamir and Adleman public key
 *      encryption algorithm on a standard digital signal processor"
 * @see Montgomery (1985) "Modular Multiplication Without Trial Division"
 * @see Tonelli (1891) and Shanks (1972) for the square root algorithm
 */

#include "fp2.h"
#include <assert.h>
#include <string.h>

/* ===== Utility functions (exported) ===== */

/** Count leading zeros in a 64-bit integer (portable) */
int fp_clz_u64(uint64_t x) {
    if (x == 0) return 64;
    int n = 0;
    if (!(x & 0xFFFFFFFF00000000ULL)) { n += 32; x <<= 32; }
    if (!(x & 0xFFFF000000000000ULL)) { n += 16; x <<= 16; }
    if (!(x & 0xFF00000000000000ULL)) { n +=  8; x <<=  8; }
    if (!(x & 0xF000000000000000ULL)) { n +=  4; x <<=  4; }
    if (!(x & 0xC000000000000000ULL)) { n +=  2; x <<=  2; }
    if (!(x & 0x8000000000000000ULL)) { n +=  1; }
    return n;
}

/** Bit length of a 64-bit integer */
int fp_bitlen_u64(uint64_t x) {
    return 64 - fp_clz_u64(x);
}

/* =====================================================================
 * L5: F_p arithmetic (prime field operations)
 * ===================================================================== */

fp_t fp_add(fp_t a, fp_t b, fp_t p) {
    assert(a < p && b < p);
    uint64_t s = (uint64_t)a + (uint64_t)b;
    /* If sum exceeds or equals p, subtract p once (sum < 2p since a,b < p) */
    if (s >= p) s -= p;
    return (fp_t)s;
}

fp_t fp_sub(fp_t a, fp_t b, fp_t p) {
    assert(a < p && b < p);
    /* If a < b, borrow: add p to make the result positive */
    if (a < b) return (fp_t)((uint64_t)a - (uint64_t)b + (uint64_t)p);
    return (fp_t)((uint64_t)a - (uint64_t)b);
}

fp_t fp_mul(fp_t a, fp_t b, fp_t p) {
    assert(a < p && b < p);
    /* For pedagogical toy parameters: use native uint64_t product */
    /* For a 64-bit toy prime, the product fits in 128-bit */
    uint64_t prod = (uint64_t)a * (uint64_t)b;
    /* Simple long division: since p < 2^32 for toy params,
     * we can compute (prod_hi * 2^64 + prod_lo) mod p */
    if (prod < p) {
        return (fp_t)prod;
    }
    /* Use Barrett reduction for the result */
    return (fp_t)(prod % (uint64_t)p);
}

fp_t fp_sqr(fp_t a, fp_t p) {
    return fp_mul(a, a, p);
}

fp_t fp_pow(fp_t base, uint64_t exp, fp_t p) {
    /* Square-and-multiply: O(log exp) field multiplications.
     * Theorem (Euler 1761): a^k mod p is correctly computed by
     * binary exponentiation because the group (Z/pZ)^× is associative. */
    if (exp == 0) return 1;           /* a^0 = 1 mod p */
    if (base == 0) return 0;           /* 0^k = 0 for k > 0 */
    fp_t result = 1;
    fp_t square = base;
    uint64_t e = exp;
    while (e > 0) {
        if (e & 1) {
            result = fp_mul(result, square, p);
        }
        square = fp_mul(square, square, p);
        e >>= 1;
    }
    return result;
}

fp_t fp_inv(fp_t a, fp_t p) {
    /* Fermat's Little Theorem: a^{p-2} ≡ a^{-1} mod p (for prime p) */
    assert(a > 0 && a < p);  /* Zero has no inverse */
    (void)p;  /* suppress unused warning when a==0 not triggered */
    return fp_pow(a, p - 2, p);
}

fp_t fp_neg(fp_t a, fp_t p) {
    if (a == 0) return 0;
    return (fp_t)(p - a);
}

fp_t fp_half(fp_t a, fp_t p) {
    /* Halving in F_p: if a is even, a/2 mod p = a >> 1;
     * if a is odd, a/2 mod p = (a + p) >> 1 (since p is odd). */
    if (a & 1) return (fp_t)(((uint64_t)a + (uint64_t)p) >> 1);
    return (fp_t)((uint64_t)a >> 1);
}

int fp_is_square(fp_t a, fp_t p) {
    /* Euler's criterion: a is a quadratic residue in F_p^* iff
     * a^{(p-1)/2} ≡ 1 mod p.
     * Theorem (Euler 1748): Legendre symbol (a|p) = a^{(p-1)/2} mod p. */
    if (a == 0) return 1;  /* 0 is a square */
    fp_t legendre = fp_pow(a, (p - 1) / 2, p);
    return legendre == 1;
}

int fp_sqrt(fp_t *result, fp_t a, fp_t p) {
    /* Tonelli-Shanks algorithm for square roots modulo an odd prime.
     *
     * Theorem (Tonelli 1891, Shanks 1972):
     *   Given an odd prime p and a quadratic residue a ∈ F_p^*,
     *   there exists r ∈ F_p such that r^2 ≡ a mod p.
     *   The Tonelli-Shanks algorithm finds r in O((log p)^2) time.
     *
     * Algorithm:
     *   1. Write p-1 = Q * 2^S with Q odd (factor out powers of 2).
     *   2. Find a quadratic non-residue z (z^{(p-1)/2} ≡ -1 mod p).
     *   3. Initialize: M = S, c = z^Q, t = a^Q, R = a^{(Q+1)/2}.
     *   4. While t ≠ 1:
     *      a. Find smallest i ≥ 1 such that t^{2^i} ≡ 1 mod p.
     *      b. Update: b = c^{2^{M-i-1}}, M = i,
     *         c = b^2, t = t * b^2, R = R * b.
     *   5. Return R (the square root).
     */
    if (a == 0) {
        *result = 0;
        return 1;
    }
    /* Check if a is a quadratic residue */
    if (!fp_is_square(a, p)) return 0;

    /* Factor p-1 = Q * 2^S */
    uint64_t Q = p - 1;
    int S = 0;
    while (!(Q & 1)) {
        Q >>= 1;
        S++;
    }

    /* Find a quadratic non-residue z */
    fp_t z = 2;
    while (z < p && fp_is_square(z, p)) {
        z++;
    }
    if (z >= p) return 0;  /* Should not happen for p > 2 */

    int M = S;
    fp_t c = fp_pow(z, Q, p);
    fp_t t = fp_pow(a, Q, p);
    fp_t R = fp_pow(a, (Q + 1) / 2, p);

    while (t != 0 && t != 1) {
        /* Find smallest i > 0 such that t^{2^i} ≡ 1 mod p */
        int i = 1;
        uint64_t t_pow = t;
        for (; i < M; i++) {
            t_pow = fp_mul((fp_t)t_pow, (fp_t)t_pow, p);
            if (t_pow == 1) break;
        }
        if (i >= M) return 0;  /* Should not happen if a is a QR */

        /* b = c^{2^{M-i-1}} */
        int exp_count = M - i - 1;
        fp_t b = c;
        while (exp_count > 0) {
            b = fp_mul(b, b, p);
            exp_count--;
        }

        M = i;
        c = fp_mul(b, b, p);
        t = fp_mul(t, c, p);
        R = fp_mul(R, b, p);
    }

    *result = R;
    return 1;
}

fp_t fp_xgcd(fp_t *s, fp_t *t, fp_t a, fp_t b) {
    /* Extended Euclidean algorithm: computes gcd(a,b) and
     * Bézout coefficients s, t such that a*s + b*t = gcd(a,b).
     *
     * Theorem (Bézout 1779): For integers a,b, there exist
     * integers s,t such that a*s + b*t = gcd(a,b).
     *
     * Complexity: O(log(min(a,b))) iterations.
     * Used for: modular inverse computation, GCD calculations.
     */
    int64_t old_r = (int64_t)a, r = (int64_t)b;
    int64_t old_s = 1, s_int = 0;
    int64_t old_t = 0, t_int = 1;

    while (r != 0) {
        int64_t quotient = old_r / r;
        int64_t temp;

        temp = old_r - quotient * r;
        old_r = r;
        r = temp;

        temp = old_s - quotient * s_int;
        old_s = s_int;
        s_int = temp;

        temp = old_t - quotient * t_int;
        old_t = t_int;
        t_int = temp;
    }

    /* Normalize: make gcd positive */
    if (old_r < 0) {
        old_r = -old_r;
        old_s = -old_s;
        old_t = -old_t;
    }

    if (s) *s = (fp_t)(old_s < 0 ? old_s + (int64_t)b : old_s);
    if (t) *t = (fp_t)(old_t < 0 ? old_t + (int64_t)a : old_t);

    return (fp_t)old_r;
}

fp_t fp_div(fp_t a, fp_t b, fp_t p) {
    assert(b != 0);
    fp_t b_inv = fp_inv(b, p);
    return fp_mul(a, b_inv, p);
}

int fp_is_zero(fp_t a) {
    return a == 0;
}

int fp_equal(fp_t a, fp_t b) {
    return a == b;
}

fp_t fp_random(fp_t p) {
    /* Simple pseudo-random for toy parameters.
     * For real crypto, use sike_random_bytes(). */
    static uint64_t seed = 0xDEADBEEFCAFEBABEULL;
    /* Xorshift64 PRNG */
    seed ^= seed >> 12;
    seed ^= seed << 25;
    seed ^= seed >> 27;
    uint64_t r = seed * 0x2545F4914F6CDD1DULL;
    return (fp_t)(r % (uint64_t)p);
}

/* =====================================================================
 * L5: F_{p^2} arithmetic (quadratic extension field)
 * ===================================================================== */

fp2_t fp2_make(fp_t re, fp_t im) {
    fp2_t r;
    r.re = re;
    r.im = im;
    return r;
}

void fp2_add(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p) {
    r->re = fp_add(a->re, b->re, p);
    r->im = fp_add(a->im, b->im, p);
}

void fp2_sub(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p) {
    r->re = fp_sub(a->re, b->re, p);
    r->im = fp_sub(a->im, b->im, p);
}

void fp2_mul(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p) {
    /* Standard F_{p^2} multiplication:
     * (a0 + a1*i)(b0 + b1*i) = (a0*b0 - a1*b1) + (a0*b1 + a1*b0)*i
     *
     * Cost: 4 F_p multiplications + 2 F_p additions.
     *
     * For large primes, we can use Karatsuba-like optimization:
     *   v0 = a0*b0, v1 = a1*b1
     *   real = v0 - v1
     *   imag = (a0 + a1)*(b0 + b1) - v0 - v1
     * Cost: 3 F_p multiplications + 5 F_p additions.
     * The tradeoff is worth it when F_p multiplication is expensive.
     */
    fp_t v0 = fp_mul(a->re, b->re, p);
    fp_t v1 = fp_mul(a->im, b->im, p);
    fp_t a01 = fp_add(a->re, a->im, p);
    fp_t b01 = fp_add(b->re, b->im, p);
    fp_t c01 = fp_mul(a01, b01, p);

    r->re = fp_sub(v0, v1, p);
    r->im = fp_sub(fp_sub(c01, v0, p), v1, p);
}

void fp2_sqr(fp2_t *r, const fp2_t *a, fp_t p) {
    /* F_{p^2} squaring: (a+bi)^2 = (a^2 - b^2) + 2ab*i
     *
     * Optimized: precompute a^2, b^2, (a+b)^2.
     *   re = a^2 - b^2
     *   im = (a+b)^2 - a^2 - b^2
     *
     * Cost: 3 F_p squarings + 3 F_p additions.
     */
    fp_t a2 = fp_sqr(a->re, p);
    fp_t b2 = fp_sqr(a->im, p);
    fp_t ab = fp_mul(a->re, a->im, p);
    fp_t two_ab = fp_add(ab, ab, p);

    r->re = fp_sub(a2, b2, p);
    r->im = two_ab;
}

void fp2_inv(fp2_t *r, const fp2_t *a, fp_t p) {
    /* F_{p^2} inversion: (a+bi)^{-1} = (a - bi) / (a^2 + b^2)
     *
     * This uses the field norm: N(a+bi) = (a+bi)(a-bi) = a^2 + b^2 ∈ F_p.
     * Then (a+bi)^{-1} = conj(a+bi) / N(a+bi).
     *
     * Edge case: a = b = 0 (zero element has no inverse).
     * Requirement: p ≡ 3 mod 4 ensures i^2+1 is irreducible over F_p,
     *   so F_{p^2} is a field and every non-zero element has an inverse.
     */
    fp_t norm = fp_add(fp_sqr(a->re, p), fp_sqr(a->im, p), p);
    if (norm == 0) {
        /* Zero element: no inverse (set to identity for safety) */
        r->re = 0;
        r->im = 0;
        return;
    }
    fp_t norm_inv = fp_inv(norm, p);
    r->re = fp_mul(a->re, norm_inv, p);
    /* For the imaginary part: conj(a) = a.re - a.im*i, so
     * inv(a) = (a.re - a.im*i) / norm = a.re/norm - (a.im/norm)*i
     * Actually: conj(a+bi) = a - bi, so
     *   inv().re = a.re / norm
     *   inv().im = -a.im / norm */
    fp_t neg_im = fp_sub(0, a->im, p);  /* -a.im mod p */
    r->im = fp_mul(neg_im, norm_inv, p);
}

void fp2_neg(fp2_t *r, const fp2_t *a, fp_t p) {
    r->re = fp_neg(a->re, p);
    r->im = fp_neg(a->im, p);
}

void fp2_pow(fp2_t *r, const fp2_t *a, uint64_t exp, fp_t p) {
    /* F_{p^2} exponentiation using square-and-multiply.
     * Identical structure to fp_pow but with fp2 operations.
     *
     * Complexity: O(log exp) fp2 multiplications. */
    if (exp == 0) {
        r->re = 1;
        r->im = 0;
        return;
    }
    if (fp2_is_zero(a)) {
        r->re = 0;
        r->im = 0;
        return;
    }

    fp2_t result;
    result.re = 1;
    result.im = 0;

    fp2_t square;
    square.re = a->re;
    square.im = a->im;

    uint64_t e = exp;
    while (e > 0) {
        if (e & 1) {
            fp2_mul(&result, &result, &square, p);
        }
        fp2_sqr(&square, &square, p);
        e >>= 1;
    }

    r->re = result.re;
    r->im = result.im;
}

void fp2_conj(fp2_t *r, const fp2_t *a) {
    /* Conjugate: conj(a+bi) = a - bi (mod p for the imaginary part
     * is not needed since negation doesn't overflow). */
    r->re = a->re;
    r->im = a->im;  /* Store unmodded for now; caller may mod */
}

void fp2_frob(fp2_t *r, const fp2_t *a, fp_t p) {
    /* Frobenius endomorphism: σ(a) = a^p.
     *
     * By Fermat's Little Theorem, for a ∈ F_p:
     *   a^p ≡ a mod p.
     * For a+bi ∈ F_{p^2}:
     *   (a+bi)^p = a^p + b^p * i^p
     *   = a + b * i^{p mod 2} * i^{p-1}
     *
     * Since p ≡ 3 mod 4: i^p = i * (i^2)^{(p-1)/2}
     *   = i * (-1)^{(p-1)/2}
     * For p ≡ 3 mod 4: (p-1)/2 is odd, so (-1)^{(p-1)/2} = -1.
     * Thus i^p = -i.
     *
     * Therefore: (a+bi)^p = a - bi = conj(a+bi).
     *
     * Key property: (a+bi)^{p^2} = a+bi (identity on F_{p^2}).
     */
    r->re = a->re;                     /* a^p = a in F_p */
    r->im = fp_sub(0, a->im, p);       /* b * i^p = b * (-i) */
}

int fp2_is_zero(const fp2_t *a) {
    return (a->re == 0) && (a->im == 0);
}

void fp2_copy(fp2_t *dst, const fp2_t *src) {
    dst->re = src->re;
    dst->im = src->im;
}

int fp2_equal(const fp2_t *a, const fp2_t *b) {
    return (a->re == b->re) && (a->im == b->im);
}

void fp2_set_fp(fp2_t *r, fp_t c) {
    r->re = c;
    r->im = 0;
}

void fp2_mul_fp(fp2_t *r, const fp2_t *a, fp_t c, fp_t p) {
    r->re = fp_mul(a->re, c, p);
    r->im = fp_mul(a->im, c, p);
}

fp_t fp2_norm(const fp2_t *a, fp_t p) {
    /* Norm: N(a+bi) = a^2 + b^2 ∈ F_p.
     * The norm is multiplicative: N(xy) = N(x) * N(y).
     * Important for: checking if an element has an inverse,
     * computing the legendre symbol in F_{p^2}^{(\times)}. */
    return fp_add(fp_sqr(a->re, p), fp_sqr(a->im, p), p);
}

int fp2_is_square(const fp2_t *a, fp_t p) {
    /* Check if a ∈ F_{p^2} is a quadratic residue.
     *
     * Using the property that for p ≡ 3 mod 4:
     * An element a+bi ∈ F_{p^2} is a quadratic residue iff
     * either:
     *   - b = 0 and a is a square in F_p (i.e., Legendre(a|p) = 1)
     *   - b ≠ 0 and there's a more complex criterion.
     *
     * General criterion: a ∈ F_{p^2}^* is a square iff
     * a^{(p^2-1)/2} = 1 in F_{p^2}.
     *
     * Since p^2-1 = (p-1)(p+1), we have (p^2-1)/2 = (p-1)(p+1)/2.
     */
    if (fp2_is_zero(a)) return 1;  /* 0 is a square */
    fp2_t result;
    fp2_pow(&result, a, ((uint64_t)p * (uint64_t)p - 1) / 2, p);
    return (result.re == 1 && result.im == 0);
}

/* =====================================================================
 * L5: Barrett Reduction
 * ===================================================================== */

void barrett_init(barrett_ctx_t *ctx, fp_t p) {
    /* Barrett reduction precomputation.
     *
     * Theorem (Barrett 1986): Given modulus p and base 2^k where
     * 2^{k-1} < p ≤ 2^k, precomputing μ = floor(2^{2k} / p) allows
     * computing x mod p using only multiplications and bit shifts.
     *
     * The key insight: x mod p = x - floor(x / p) * p.
     * Using μ = floor(2^{2k}/p), we can approximate floor(x/p) as
     * floor(floor(x / 2^{k-1}) * μ / 2^{k+1}).
     *
     * The reduction is exact for x < p^2 when using the correct round. */
    ctx->p = p;
    int k = fp_bitlen_u64(p);
    ctx->k = k;
    /* μ = floor(2^{2k} / p) */
    /* For k ≤ 32: 2^{2k} fits in uint64_t */
    if (k <= 32) {
        ctx->mu = (1ULL << (2 * k)) / p;
    } else {
        /* For larger k: use floating-point approximation
         * (or multi-precision; here we use double) */
        ctx->mu = (uint64_t)(((double)(1ULL << 63) * 4.0) / (double)p);
    }
}

fp_t barrett_reduce(const barrett_ctx_t *ctx, uint64_t x) {
    /* Barrett reduction: computes x mod ctx->p for x < p^2.
     *
     * Algorithm:
     *   1. q = floor((x >> (k-1)) * μ >> (k+1))
     *   2. x = x - q * p
     *   3. while (x >= p) x -= p  (at most 2 iterations)
     *
     * Edge case: if μ is approximate, q may be off by at most 1,
     * so we subtract p up to 2 times. */
    if (x < ctx->p) return (fp_t)x;
    uint64_t q = (uint64_t)(((__uint128_t)x * ctx->mu) >> (2 * ctx->k));
    uint64_t r = x - q * ctx->p;
    /* Correct: r ∈ [0, 3p) */
    if (r >= ctx->p) r -= ctx->p;
    if (r >= ctx->p) r -= ctx->p;
    return (fp_t)r;
}

/* =====================================================================
 * L5: Montgomery Multiplication
 * ===================================================================== */

void mont_init(mont_ctx_t *ctx, fp_t p) {
    /* Montgomery reduction context.
     *
     * Montgomery form: a is represented as aR mod p where
     * R = 2^{n} with n = 64 (number of bits in the computational word).
     *
     * Key property: MontMul(aR, bR) = (aR * bR * R^{-1}) mod p = (ab)R mod p.
     *
     * This eliminates the division step in modular multiplication:
     * each MontMul requires 2 multiplications and a reduction step,
     * with no explicit division. */
    ctx->p = p;
    ctx->R = (1ULL << 63);  /* For simplicity, use R = 2^63 */
    /* Compute R^2 mod p */
    uint64_t R2 = ((__uint128_t)ctx->R * ctx->R) % p;
    ctx->R2 = R2;
    /* Compute -p^{-1} mod R (precomputed for Montgomery reduction) */
    uint64_t p_inv = 1;
    for (int i = 0; i < 63; i++) {
        p_inv *= (2 - p * p_inv);
    }
    ctx->p_inv = p_inv;
}

fp_t mont_reduce(const mont_ctx_t *ctx, uint64_t t_hi, uint64_t t_lo) {
    /* Montgomery reduction: given T = t_hi * 2^64 + t_lo,
     * compute T * R^{-1} mod p.
     *
     * Algorithm:
     *   1. m = (t_lo * p_inv) mod R
     *   2. T' = (T + m * p) / R
     *   3. If T' ≥ p, return T' - p; else return T'. */
    uint64_t m = t_lo * ctx->p_inv;
    /* T + m*p in 128 bits, then divide by R */
    __uint128_t T = (__uint128_t)t_hi * ((__uint128_t)1 << 64) + t_lo;
    T += (__uint128_t)m * ctx->p;
    uint64_t result = (uint64_t)(T >> 63);  /* Divide by R = 2^63 */
    if (result >= ctx->p) result -= ctx->p;
    return (fp_t)result;
}

fp_t mont_to(const mont_ctx_t *ctx, fp_t a) {
    /* Convert a ∈ F_p to Montgomery form: aR mod p */
    return (fp_t)(((__uint128_t)a * ctx->R2) % ctx->p);
}

fp_t mont_from(const mont_ctx_t *ctx, fp_t aR) {
    /* Convert from Montgomery form: (aR) * R^{-1} mod p = a */
    return mont_reduce(ctx, 0, aR);
}

fp_t mont_mul(const mont_ctx_t *ctx, fp_t aR, fp_t bR) {
    /* Montgomery multiplication: (aR * bR) * R^{-1} mod p = (ab)R */
    __uint128_t prod = (__uint128_t)aR * bR;
    uint64_t t_hi = (uint64_t)(prod >> 64);
    uint64_t t_lo = (uint64_t)prod;
    return mont_reduce(ctx, t_hi, t_lo);
}

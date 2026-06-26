/**
 * @file fp2.h
 * @brief F_p and F_{p^2} arithmetic for SIKE
 *
 * Implements base field F_p and quadratic extension field F_{p^2} = F_p[i]/(i^2+1).
 * For SIDH/SIKE, the extension field F_{p^2} is the native field of operation.
 * Requirement: p ≡ 3 mod 4 so that i^2 + 1 is irreducible over F_p.
 *
 * L1 Definitions: F_p, F_{p^2}, prime field, quadratic extension
 * L2 Core Concepts: modular arithmetic, field extension, Frobenius automorphism
 * L3 Math Structures: (F_p,+,*) prime field; (F_{p^2},+,*) degree-2 extension
 * L5 Algorithms: Barrett reduction, Tonelli-Shanks sqrt, binary GCD, pow
 *
 * Course References:
 * - MIT 6.875: Finite field arithmetic for cryptography
 * - Stanford CS255: Field extensions in elliptic curve cryptography
 * - ETH 263-4650: Advanced Complexity (cryptographic assumptions)
 *
 * @see Costello, Longa, Naehrig (2016) "Efficient Algorithms for SIDH"
 * @see Jao & De Feo (2011) "Towards Quantum-Resistant Cryptosystems"
 */

#ifndef FP2_H
#define FP2_H

#include <stdint.h>
#include <stddef.h>

/* ===== L1: Field element type definitions ===== */

/** F_p element: integer modulo p, stored as uint64_t */
typedef uint64_t fp_t;

/** F_{p^2} element: a + b*i where a,b ∈ F_p and i^2 = -1 mod p */
typedef struct {
    fp_t re; /**< Real part a */
    fp_t im; /**< Imaginary part b */
} fp2_t;

/** Point on projective line P^1(F_{p^2}): (X:Z) with X,Z ∈ F_{p^2} */
typedef struct {
    fp2_t X;
    fp2_t Z;
} fp2_proj_t;

/* ===== L1: SIKE prime parameter set ===== */

/**
 * SIKE parameter set: p = c * 2^eA * 3^eB - 1 where c is a cofactor.
 * Standard SIKE uses c=1: p = 2^eA * 3^eB - 1.
 * For the toy parameter set: p = 2^4 * 3^3 - 1 = 431.
 */
typedef struct {
    fp_t    p;             /**< Prime p = 2^eA * 3^eB - 1        */
    size_t  eA;            /**< Exponent for 2-power: 2^eA       */
    size_t  eB;            /**< Exponent for 3-power: 3^eB       */
    fp_t    two_pow_eA;    /**< Precomputed 2^eA mod p           */
    fp_t    three_pow_eB;  /**< Precomputed 3^eB mod p           */
    /** Public basis points for Alice (order-2^eA) */
    fp2_t   P_A_X, P_A_Z;
    fp2_t   Q_A_X, Q_A_Z;
    /** Public basis points for Bob (order-3^eB) */
    fp2_t   P_B_X, P_B_Z;
    fp2_t   Q_B_X, Q_B_Z;
    /** Starting Montgomery curve coefficient A for E_0: y^2 = x^3 + A*x^2 + x */
    fp_t    A_start;
    /** A24_start = (A_start + 2) / 4 mod p */
    fp_t    A24_start;
} sike_params_t;

/* ===== L5: F_p arithmetic (prime field operations) ===== */

/** Modular addition: (a + b) mod p, assumes a,b < p */
fp_t fp_add(fp_t a, fp_t b, fp_t p);

/** Modular subtraction: (a - b) mod p, assumes a,b < p */
fp_t fp_sub(fp_t a, fp_t b, fp_t p);

/** Modular multiplication: (a * b) mod p */
fp_t fp_mul(fp_t a, fp_t b, fp_t p);

/** Modular squaring: a^2 mod p (optimized with Barrett) */
fp_t fp_sqr(fp_t a, fp_t p);

/** Modular exponentiation: base^exp mod p (square-and-multiply, O(log exp)) */
fp_t fp_pow(fp_t base, uint64_t exp, fp_t p);

/** Modular inverse: a^{-1} mod p using Fermat's little theorem (a^(p-2) mod p) */
fp_t fp_inv(fp_t a, fp_t p);

/** Modular negation: (-a) mod p */
fp_t fp_neg(fp_t a, fp_t p);

/** Modular halving: a/2 mod p (if a is even: a>>1; else (a+p)>>1) */
fp_t fp_half(fp_t a, fp_t p);

/** Check if a is a quadratic residue mod p using Euler's criterion: a^((p-1)/2) mod p */
int fp_is_square(fp_t a, fp_t p);

/** Compute square root of a mod p using Tonelli-Shanks algorithm.
 *  Returns 1 on success, 0 if a is not a quadratic residue. */
int fp_sqrt(fp_t *result, fp_t a, fp_t p);

/** Extended Euclidean algorithm for gcd(a,b) and Bezout coefficients.
 *  Computes gcd(a,b) = s*a + t*b. Returns gcd. */
fp_t fp_xgcd(fp_t *s, fp_t *t, fp_t a, fp_t b);

/** Modular division: a * b^{-1} mod p */
fp_t fp_div(fp_t a, fp_t b, fp_t p);

/** Check if a is 0 mod p */
int fp_is_zero(fp_t a);

/** Check if two fp_t values are equal */
int fp_equal(fp_t a, fp_t b);

/** Generate a random element in F_p (for cryptographic use) */
fp_t fp_random(fp_t p);

/* ===== L5: F_{p^2} arithmetic (quadratic extension) ===== */

/** Create fp2_t from real and imaginary parts */
fp2_t fp2_make(fp_t re, fp_t im);

/** F_{p^2} addition: r = a + b */
void fp2_add(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p);

/** F_{p^2} subtraction: r = a - b */
void fp2_sub(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p);

/** F_{p^2} multiplication: (a0+a1i)(b0+b1i) = (a0b0 - a1b1) + (a0b1 + a1b0)i */
void fp2_mul(fp2_t *r, const fp2_t *a, const fp2_t *b, fp_t p);

/** F_{p^2} squaring: (a+bi)^2 = (a^2 - b^2) + 2ab*i */
void fp2_sqr(fp2_t *r, const fp2_t *a, fp_t p);

/** F_{p^2} inverse: (a+bi)^{-1} = (a-bi)/(a^2+b^2) */
void fp2_inv(fp2_t *r, const fp2_t *a, fp_t p);

/** F_{p^2} negation: r = -a */
void fp2_neg(fp2_t *r, const fp2_t *a, fp_t p);

/** F_{p^2} exponentiation: r = a^exp using square-and-multiply */
void fp2_pow(fp2_t *r, const fp2_t *a, uint64_t exp, fp_t p);

/** Conjugate: conj(a+bi) = a - bi */
void fp2_conj(fp2_t *r, const fp2_t *a);

/** Frobenius map: σ(a) = a^p. Since p≡3 mod 4: (a+bi)^p = a - bi = conj(a) */
void fp2_frob(fp2_t *r, const fp2_t *a, fp_t p);

/** Check if fp2 element is zero (both re and im are 0) */
int fp2_is_zero(const fp2_t *a);

/** Copy fp2 element: dst = src */
void fp2_copy(fp2_t *dst, const fp2_t *src);

/** Compare two fp2 elements for equality */
int fp2_equal(const fp2_t *a, const fp2_t *b);

/** Set fp2 to a constant in F_p: r = (c, 0) */
void fp2_set_fp(fp2_t *r, fp_t c);

/** Multiply fp2 by F_p scalar: r = a * c where c ∈ F_p */
void fp2_mul_fp(fp2_t *r, const fp2_t *a, fp_t c, fp_t p);

/** Norm of a: N(a) = a * conj(a) = a.re^2 + a.im^2 ∈ F_p */
fp_t fp2_norm(const fp2_t *a, fp_t p);

/** Test if a ∈ F_{p^2} is a quadratic residue in F_{p^2} */
int fp2_is_square(const fp2_t *a, fp_t p);

/* ===== L5: Barrett reduction (efficient modular reduction) ===== */

/**
 * Barrett reduction context for efficient reduction without division.
 * For modulus p, precompute μ = floor(2^{2k} / p) where 2^{k-1} < p ≤ 2^k.
 */
typedef struct {
    uint64_t p;
    uint64_t mu;
    int      k;
} barrett_ctx_t;

/** Initialize Barrett reduction context */
void barrett_init(barrett_ctx_t *ctx, fp_t p);

/** Barrett reduction: compute x mod p for x < p^2 */
fp_t barrett_reduce(const barrett_ctx_t *ctx, uint64_t x);

/** Montgomery multiplication: a * b * R^{-1} mod p (for batch operations) */
typedef struct {
    uint64_t p;       /**< Modulus */
    uint64_t R;       /**< 2^64 mod p (for 64-bit word) */
    uint64_t R2;      /**< R^2 mod p */
    uint64_t p_inv;   /**< -p^{-1} mod 2^64 */
} mont_ctx_t;

/** Initialize Montgomery multiplication context */
void mont_init(mont_ctx_t *ctx, fp_t p);

/** Montgomery reduction: t * R^{-1} mod p */
fp_t mont_reduce(const mont_ctx_t *ctx, uint64_t t_hi, uint64_t t_lo);

/** Convert to Montgomery form: a -> a*R mod p */
fp_t mont_to(const mont_ctx_t *ctx, fp_t a);

/** Convert from Montgomery form: a*R -> a mod p */
fp_t mont_from(const mont_ctx_t *ctx, fp_t aR);

/** Montgomery multiply: (aR * bR) * R^{-1} mod p = (a*b)R mod p */
fp_t mont_mul(const mont_ctx_t *ctx, fp_t aR, fp_t bR);

/* ===== Utility functions ===== */

/** Count leading zeros in a 64-bit integer */
int fp_clz_u64(uint64_t x);

/** Bit length of a 64-bit integer (exported for cross-module use) */
int fp_bitlen_u64(uint64_t x);

#endif /* FP2_H */

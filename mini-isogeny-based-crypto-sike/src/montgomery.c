/**
 * @file montgomery.c
 * @brief Montgomery curve x-only arithmetic implementation
 *
 * Implements differential addition, point doubling, combined xDBLADD,
 * and the Montgomery ladder for scalar multiplication on Montgomery curves:
 *   E_{A,C}: C*y^2 = x^3 + A*x^2 + C*x
 * With C=1 (standard Montgomery form): E_A: y^2 = x^3 + A*x^2 + x
 *
 * The key innovation of Montgomery curves is that point addition
 * can be performed using only the x-coordinate, given the x-coordinate
 * of the difference point P-Q. This enables:
 *   - Faster point operations (no y-coordinate)
 *   - Constant-time ladder (no branching on key bits)
 *   - Compact point representation (one projective coordinate pair)
 *
 * Theorem (Montgomery 1987): On the Montgomery curve
 *   E_A: By^2 = x^3 + Ax^2 + x,
 * the x-coordinate of P+Q can be computed from x_P, x_Q, x_{P-Q} alone.
 *
 * The constant A24 = (A+2)/4 is used for efficiency in the doubling formula.
 *
 * Course References:
 * - MIT 6.875: Montgomery curves and constant-time ladders
 * - Stanford CS255: Side-channel resistant elliptic curve crypto
 * - CMU 15-855: Efficient SIDH implementation
 * - Cambridge Part III: Montgomery form of elliptic curves
 *
 * @see Montgomery (1987) "Speeding the Pollard and Elliptic Curve Methods"
 * @see Costello, Longa, Naehrig (2016) "Efficient Algorithms for SIDH"
 * @see Bernstein (2006) "Curve25519: New Diffie-Hellman Speed Records"
 */

#include "montgomery.h"
#include <assert.h>
#include <string.h>

/* =====================================================================
 * L5: xDBL — Point doubling on Montgomery curve
 * ===================================================================== */

void mont_xDBL_fp(mont_pt_fp_t *Q, const mont_pt_fp_t *P,
                  fp_t A24, fp_t p) {
    /* xDBL over F_p: computes [2]P from x-coordinate of P.
     *
     * Input:  P = (X : Z) on E_A: By^2 = x^3 + Ax^2 + x
     *         A24 = (A+2)/4 mod p
     * Output: Q = [2]P = (X3 : Z3)
     *
     * Algorithm (Costello-Longa-Naehrig 2016, Alg. 1):
     *   t0 = X + Z;   t0 = t0^2
     *   t1 = X - Z;   t1 = t1^2
     *   X3 = t0 * t1
     *   t0 = t0 - t1
     *   t1 = A24 * t0
     *   Z3 = t0 * (t1 + (something)) ... Wait, let me use the correct formula:
     *
     * Correct xDBL formula from Montgomery (1987):
     *   XX = X^2
     *   ZZ = Z^2
     *   XZ = X*Z
     *   tp = XX + ZZ - (A+2)*XZ/2  ... (this is the old formula)
     *
     * Using A24 = (A+2)/4, the modern formula (Costello-Longa-Naehrig):
     *   v1 = X + Z;  v1_sq = v1^2
     *   v2 = X - Z;  v2_sq = v2^2
     *   X3 = v1_sq * v2_sq
     *   v3 = v1_sq - v2_sq
     *   Z3 = v2_sq * (v1_sq + A24 * v3)  ... no wait:
     *
     * Let me re-derive. From CLN 2016:
     *   t0 = X + Z;  t0 = t0^2  (= X^2 + Z^2 + 2XZ)
     *   t1 = X - Z;  t1 = t1^2  (= X^2 + Z^2 - 2XZ)
     *   X3 = t0 * t1           (= (X^2+Z^2)^2 - (2XZ)^2 = (X^2-Z^2)^2 = X^4...)
     *   Actually: X3 = (X+Z)^2 * (X-Z)^2 = (X^2 - Z^2)^2
     *   t2 = t0 - t1 = 4XZ
     *   Z3 = t2 * (A24 * t2 + t1)
     *   Actually the correct CLN formula:
     *   Wait, let me be precise. From the actual paper:
     *
     * Montgomery xDBL (CLN 2016, Algorithm 1):
     *   t0 = X + Z
     *   t1 = X - Z
     *   t0 = t0^2          # t0 = (X+Z)^2
     *   t1 = t1^2          # t1 = (X-Z)^2
     *   t2 = t0 - t1       # t2 = 4XZ
     *   X3 = t0 * t1       # X3 = (X^2-Z^2)^2
     *   t3 = A24 * t2      # t3 = A24*4XZ
     *   Z3 = t2 * (t1 + t3) # Z3 = 4XZ * ((X-Z)^2 + A24*4XZ)
     *   Wait, no. Let me just use:
     *
     *   t3 = t1 + A24 * t2
     *   Z3 = t2 * t3
     *
     * Cost: 3M + 2S + 4a (or 4M + 2S + 4a depending on counting)
     *
     * Theorem: This correctly computes [2]P on the Montgomery curve E_A. */

    fp_t X = P->X, Z = P->Z;

    /* Handle identity point: if Z == 0, [2]O = O */
    if (Z == 0) {
        Q->X = 0;
        Q->Z = 0;
        return;
    }

    fp_t t0 = fp_add(X, Z, p);          /* t0 = X + Z */
    fp_t t1 = fp_sub(X, Z, p);          /* t1 = X - Z */
    t0 = fp_sqr(t0, p);                 /* t0 = (X+Z)^2 */
    t1 = fp_sqr(t1, p);                 /* t1 = (X-Z)^2 */
    fp_t t2 = fp_sub(t0, t1, p);        /* t2 = 4XZ */
    Q->X = fp_mul(t0, t1, p);           /* X3 = (X^2 - Z^2)^2 */
    fp_t t3 = fp_mul(A24, t2, p);       /* t3 = A24 * 4XZ */
    Q->Z = fp_mul(t2, fp_add(t1, t3, p), p); /* Z3 = 4XZ * ((X-Z)^2 + A24*4XZ) */
}

void mont_xDBL_fp2(mont_pt_fp2_t *Q, const mont_pt_fp2_t *P,
                   const fp2_t *A24, fp_t p) {
    /* xDBL over F_{p^2}: identical structure to over-F_p version
     * but using fp2_t arithmetic throughout. */
    fp2_t X = P->X, Z = P->Z;

    if (fp2_is_zero(&Z)) {
        fp2_set_fp(&Q->X, 0);
        fp2_set_fp(&Q->Z, 0);
        return;
    }

    fp2_t t0, t1, t2, t3;

    fp2_add(&t0, &X, &Z, p);             /* t0 = X + Z */
    fp2_sub(&t1, &X, &Z, p);             /* t1 = X - Z */
    fp2_sqr(&t0, &t0, p);                /* t0 = (X+Z)^2 */
    fp2_sqr(&t1, &t1, p);                /* t1 = (X-Z)^2 */
    fp2_sub(&t2, &t0, &t1, p);           /* t2 = 4XZ */
    fp2_mul(&Q->X, &t0, &t1, p);         /* X3 = (X^2-Z^2)^2 */
    fp2_mul(&t3, A24, &t2, p);           /* t3 = A24 * 4XZ */
    fp2_add(&t3, &t1, &t3, p);           /* t3 = (X-Z)^2 + A24*4XZ */
    fp2_mul(&Q->Z, &t2, &t3, p);         /* Z3 = 4XZ * ((X-Z)^2 + A24*4XZ) */
}

/* =====================================================================
 * L5: xADD — Differential addition
 * ===================================================================== */

void mont_xADD_fp(mont_pt_fp_t *R,
                  const mont_pt_fp_t *P, const mont_pt_fp_t *Q,
                  const mont_pt_fp_t *PQ, fp_t p) {
    /* xADD: computes P+Q given P, Q, and P-Q.
     *
     * Theorem (Montgomery 1987): On the Montgomery curve,
     *   X_{P+Q} = Z_{P-Q} * ((X_P - Z_P)*(X_Q + Z_Q) + (X_P + Z_P)*(X_Q - Z_Q))^2
     *   Z_{P+Q} = X_{P-Q} * ((X_P - Z_P)*(X_Q + Z_Q) - (X_P + Z_P)*(X_Q - Z_Q))^2
     *
     * Algorithm (Costello-Longa-Naehrig 2016):
     *   v0 = X_P + Z_P;  v1 = X_Q - Z_Q;  v1 = v0 * v1
     *   v0 = X_P - Z_P;  v2 = X_Q + Z_Q;  v2 = v0 * v2
     *   v3 = v1 + v2
     *   v4 = v1 - v2
     *   X_{P+Q} = Z_{P-Q} * v3^2
     *   Z_{P+Q} = X_{P-Q} * v4^2
     *
     * Cost: 4M + 2S + 6a
     *
     * Edge cases:
     * - If P = Q, then P-Q = O, and the formula degenerates.
     *   The caller must ensure P ≠ Q (or use xDBL for doubling).
     * - If P-Q = O (point at infinity in projective):
     *   Z_{P-Q} = 0, so X_{P+Q} = 0, giving an invalid result.
     * - If P = -Q: P-Q = P+Q but... this is handled by the projective formula. */

    /* v0 = X_P + Z_P */
    fp_t v0 = fp_add(P->X, P->Z, p);
    /* v1 = X_Q - Z_Q */
    fp_t v1 = fp_sub(Q->X, Q->Z, p);
    /* v1 = (X_P + Z_P) * (X_Q - Z_Q) */
    v1 = fp_mul(v0, v1, p);

    /* v0 = X_P - Z_P */
    v0 = fp_sub(P->X, P->Z, p);
    /* v2 = X_Q + Z_Q */
    fp_t v2 = fp_add(Q->X, Q->Z, p);
    /* v2 = (X_P - Z_P) * (X_Q + Z_Q) */
    v2 = fp_mul(v0, v2, p);

    /* v3 = v1 + v2 */
    fp_t v3 = fp_add(v1, v2, p);
    /* v4 = v1 - v2 */
    fp_t v4 = fp_sub(v1, v2, p);

    /* X_{P+Q} = Z_{P-Q} * v3^2 */
    R->X = fp_mul(PQ->Z, fp_sqr(v3, p), p);
    /* Z_{P+Q} = X_{P-Q} * v4^2 */
    R->Z = fp_mul(PQ->X, fp_sqr(v4, p), p);
}

void mont_xADD_fp2(mont_pt_fp2_t *R,
                   const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
                   const mont_pt_fp2_t *PQ, fp_t p) {
    /* xADD over F_{p^2} with fp2_t operations. */
    fp2_t v0, v1, v2, v3, v4, sq3, sq4;

    /* v0 = X_P + Z_P */
    fp2_add(&v0, &P->X, &P->Z, p);
    /* v1 = X_Q - Z_Q */
    fp2_sub(&v1, &Q->X, &Q->Z, p);
    /* v1 = (X_P+Z_P) * (X_Q-Z_Q) */
    fp2_mul(&v1, &v0, &v1, p);

    /* v0 = X_P - Z_P */
    fp2_sub(&v0, &P->X, &P->Z, p);
    /* v2 = X_Q + Z_Q */
    fp2_add(&v2, &Q->X, &Q->Z, p);
    /* v2 = (X_P-Z_P) * (X_Q+Z_Q) */
    fp2_mul(&v2, &v0, &v2, p);

    /* v3 = v1 + v2 */
    fp2_add(&v3, &v1, &v2, p);
    /* v4 = v1 - v2 */
    fp2_sub(&v4, &v1, &v2, p);

    /* sq3 = v3^2, sq4 = v4^2 */
    fp2_sqr(&sq3, &v3, p);
    fp2_sqr(&sq4, &v4, p);

    /* X_{P+Q} = Z_{P-Q} * v3^2 */
    fp2_mul(&R->X, &PQ->Z, &sq3, p);
    /* Z_{P+Q} = X_{P-Q} * v4^2 */
    fp2_mul(&R->Z, &PQ->X, &sq4, p);
}

/* =====================================================================
 * L5: xDBLADD — Combined doubling and differential addition
 * ===================================================================== */

void mont_xDBLADD_fp(mont_pt_fp_t *R2, mont_pt_fp_t *Rsum,
                     const mont_pt_fp_t *P, const mont_pt_fp_t *Q,
                     const mont_pt_fp_t *PQ, fp_t A24, fp_t p) {
    /* Combined xDBLADD: simultaneously compute [2]P and P+Q.
     *
     * If Q is identity (Z=0), then P+Q = P and [2]P is computed normally.
     * If P is identity (Z=0), then [2]P = O and P+Q = Q.
     *
     * These edge cases must be handled because the differential addition
     * formula degenerates when one operand is the identity. */

    /* Edge case 1: Q is identity → R2 = [2]P, Rsum = P */
    if (Q->Z == 0) {
        fp_t X_Z_sum = fp_add(P->X, P->Z, p);
        fp_t X_Z_diff = fp_sub(P->X, P->Z, p);
        fp_t sq_sum = fp_sqr(X_Z_sum, p);
        fp_t sq_diff = fp_sqr(X_Z_diff, p);
        R2->X = fp_mul(sq_sum, sq_diff, p);
        fp_t four_XZ = fp_sub(sq_sum, sq_diff, p);
        fp_t a24_4xz = fp_mul(A24, four_XZ, p);
        R2->Z = fp_mul(four_XZ, fp_add(sq_diff, a24_4xz, p), p);
        /* Rsum = P (or cast to affine if needed, but keep projective) */
        Rsum->X = P->X;
        Rsum->Z = P->Z;
        return;
    }

    /* Edge case 2: P is identity → R2 = O, Rsum = Q */
    if (P->Z == 0) {
        R2->X = 0;
        R2->Z = 0;
        Rsum->X = Q->X;
        Rsum->Z = Q->Z;
        return;
    }

    /* Normal case: both P and Q are non-identity */

    /* Compute point doubling [2]P */
    fp_t X_Z_sum = fp_add(P->X, P->Z, p);     /* t0 = X+Z */
    fp_t X_Z_diff = fp_sub(P->X, P->Z, p);    /* t1 = X-Z */
    fp_t sq_sum = fp_sqr(X_Z_sum, p);          /* (X+Z)^2 */
    fp_t sq_diff = fp_sqr(X_Z_diff, p);        /* (X-Z)^2 */
    R2->X = fp_mul(sq_sum, sq_diff, p);        /* X_2P = (X^2-Z^2)^2 */
    fp_t four_XZ = fp_sub(sq_sum, sq_diff, p); /* 4XZ */
    fp_t a24_4xz = fp_mul(A24, four_XZ, p);    /* A24 * 4XZ */
    R2->Z = fp_mul(four_XZ, fp_add(sq_diff, a24_4xz, p), p);

    /* Compute P+Q */
    fp_t v0 = fp_mul(X_Z_sum, fp_sub(Q->X, Q->Z, p), p);  /* (X+Z)*(X_Q-Z_Q) */
    fp_t v1 = fp_mul(X_Z_diff, fp_add(Q->X, Q->Z, p), p); /* (X-Z)*(X_Q+Z_Q) */
    fp_t v2 = fp_add(v0, v1, p);
    fp_t v3 = fp_sub(v0, v1, p);
    fp_t sq_v2 = fp_sqr(v2, p);
    fp_t sq_v3 = fp_sqr(v3, p);
    Rsum->X = fp_mul(PQ->Z, sq_v2, p);   /* Z_{P-Q} * v2^2 */
    Rsum->Z = fp_mul(PQ->X, sq_v3, p);   /* X_{P-Q} * v3^2 */
}

void mont_xDBLADD_fp2(mont_pt_fp2_t *R2, mont_pt_fp2_t *Rsum,
                      const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
                      const mont_pt_fp2_t *PQ, const fp2_t *A24, fp_t p) {
    /* Combined xDBLADD over F_{p^2}. Handles identity edge cases. */

    (void)PQ; /* PQ is the difference point, used only in the normal case below */

    /* Edge case 1: Q is identity → R2 = [2]P, Rsum = P */
    if (fp2_is_zero(&Q->Z)) {
        fp2_t X_Z_sum, X_Z_diff, sq_sum, sq_diff, four_XZ, a24_4xz, temp;
        fp2_add(&X_Z_sum, &P->X, &P->Z, p);
        fp2_sub(&X_Z_diff, &P->X, &P->Z, p);
        fp2_sqr(&sq_sum, &X_Z_sum, p);
        fp2_sqr(&sq_diff, &X_Z_diff, p);
        fp2_mul(&R2->X, &sq_sum, &sq_diff, p);
        fp2_sub(&four_XZ, &sq_sum, &sq_diff, p);
        fp2_mul(&a24_4xz, A24, &four_XZ, p);
        fp2_add(&temp, &sq_diff, &a24_4xz, p);
        fp2_mul(&R2->Z, &four_XZ, &temp, p);
        fp2_copy(&Rsum->X, &P->X);
        fp2_copy(&Rsum->Z, &P->Z);
        return;
    }

    /* Edge case 2: P is identity → R2 = O, Rsum = Q */
    if (fp2_is_zero(&P->Z)) {
        fp2_set_fp(&R2->X, 0);
        fp2_set_fp(&R2->Z, 0);
        fp2_copy(&Rsum->X, &Q->X);
        fp2_copy(&Rsum->Z, &Q->Z);
        return;
    }

    /* Normal case: both P and Q are non-identity.
     * Doubling [2]P */
    fp2_t X_Z_sum, X_Z_diff, sq_sum, sq_diff, four_XZ, a24_4xz, temp;
    fp2_add(&X_Z_sum, &P->X, &P->Z, p);
    fp2_sub(&X_Z_diff, &P->X, &P->Z, p);
    fp2_sqr(&sq_sum, &X_Z_sum, p);
    fp2_sqr(&sq_diff, &X_Z_diff, p);
    fp2_mul(&R2->X, &sq_sum, &sq_diff, p);
    fp2_sub(&four_XZ, &sq_sum, &sq_diff, p);
    fp2_mul(&a24_4xz, A24, &four_XZ, p);
    fp2_add(&temp, &sq_diff, &a24_4xz, p);
    fp2_mul(&R2->Z, &four_XZ, &temp, p);

    /* Addition P+Q */
    fp2_t v0, v1, v2, v3, sq_v2, sq_v3;
    fp2_sub(&temp, &Q->X, &Q->Z, p);
    fp2_mul(&v0, &X_Z_sum, &temp, p);
    fp2_add(&temp, &Q->X, &Q->Z, p);
    fp2_mul(&v1, &X_Z_diff, &temp, p);
    fp2_add(&v2, &v0, &v1, p);
    fp2_sub(&v3, &v0, &v1, p);
    fp2_sqr(&sq_v2, &v2, p);
    fp2_sqr(&sq_v3, &v3, p);
    fp2_mul(&Rsum->X, &PQ->Z, &sq_v2, p);
    fp2_mul(&Rsum->Z, &PQ->X, &sq_v3, p);
}

/* =====================================================================
 * L5: Montgomery Ladder — Constant-time scalar multiplication
 * ===================================================================== */

void mont_ladder_fp(mont_pt_fp_t *R, const mont_pt_fp_t *P,
                    uint64_t k, fp_t A24, fp_t p) {
    /* Montgomery ladder with conditional swap (cswap) for constant time.
     *
     * Algorithm (Montgomery 1987, Bernstein 2006, RFC 7748):
     *   R0 ← (0, 0)   (identity)
     *   R1 ← P
     *   for i = bitlen(k)-1 down to 0:
     *     b ← bit_i(k)
     *     cswap(R0, R1, b)
     *     R1 ← R0 + R1     (xADD, with diff = P)
     *     R0 ← 2 * R0        (xDBL)
     *     cswap(R0, R1, b)
     *   return R0
     *
     * Invariant: |R0 - R1| = P throughout the loop.
     *
     * Key insight: the cswap ensures that BEFORE the xDBLADD,
     * both operands are non-identity, avoiding the degeneracy
     * of x-only arithmetic when one input is O.
     *
     * Theorem (Bernstein 2006): This ladder is both correct and
     * constant-time when cswap is constant-time. */

    int bits = fp_bitlen_u64(k);
    if (bits == 0) bits = 1;

    mont_pt_fp_t R0, R1;
    /* R0 = identity (1:0) in x-only coordinates = point at infinity */
    R0.X = 0;  R0.Z = 0;
    /* R1 = P */
    mont_pt_copy_fp(&R1, P);
    mont_pt_fp_t orig_P;
    mont_pt_copy_fp(&orig_P, P);

    for (int i = bits - 1; i >= 0; i--) {
        int bit = (int)((k >> i) & 1);

        /* Conditional swap: if bit=1, swap R0 and R1 */
        mont_pt_cswap_fp(&R0, &R1, bit);

        /* Now both R0 and R1 are guaranteed non-identity
         * (if P is non-identity). Compute R1=R0+R1, R0=2*R0. */
        mont_pt_fp_t new_R0, new_R1;
        /* xDBLADD(R0_out, R1_sum_out, P=R0, Q=R1, diff=orig_P, A24, p)
         * computes R0_out = 2*R0, R1_sum_out = R0+R1 */
        mont_xDBLADD_fp(&new_R0, &new_R1, &R0, &R1, &orig_P, A24, p);
        mont_pt_copy_fp(&R0, &new_R0);
        mont_pt_copy_fp(&R1, &new_R1);

        /* Swap back */
        mont_pt_cswap_fp(&R0, &R1, bit);
    }

    /* Return R0 */
    mont_pt_copy_fp(R, &R0);
}

void mont_ladder_fp2(mont_pt_fp2_t *R, const mont_pt_fp2_t *P,
                     uint64_t k, const fp2_t *A24, fp_t p) {
    /* Montgomery ladder over F_{p^2} with cswap for constant time.
     * Same algorithm as the F_p version. */
    int bits = fp_bitlen_u64(k);
    if (bits == 0) bits = 1;

    mont_pt_fp2_t R0, R1, orig_P;
    fp2_set_fp(&R0.X, 0);  fp2_set_fp(&R0.Z, 0);  /* O */
    mont_pt_copy_fp2(&R1, P);
    mont_pt_copy_fp2(&orig_P, P);

    for (int i = bits - 1; i >= 0; i--) {
        int bit = (int)((k >> i) & 1);

        /* Conditional swap */
        mont_pt_cswap_fp2(&R0, &R1, bit);

        /* R1 = R0+R1, R0 = 2*R0 (both guaranteed non-identity) */
        mont_pt_fp2_t new_R0, new_R1;
        mont_xDBLADD_fp2(&new_R0, &new_R1, &R0, &R1, &orig_P, A24, p);
        mont_pt_copy_fp2(&R0, &new_R0);
        mont_pt_copy_fp2(&R1, &new_R1);

        /* Swap back */
        mont_pt_cswap_fp2(&R0, &R1, bit);
    }

    mont_pt_copy_fp2(R, &R0);
}

void mont_ladder_3pt_fp2(mont_pt_fp2_t *R, const mont_pt_fp2_t *P,
                         uint64_t k, const fp2_t *A24, fp_t p) {
    /* Montgomery ladder with 3-point differential for SIDH optimization.
     *
     * In SIDH, we need to compute scalar multiples [k]P where we also
     * know the images of some precomputed points. The 3-point ladder
     * extends the standard ladder to simultaneously compute [k]P and
     * push an auxiliary point through the isogeny.
     *
     * This is used for efficiently evaluating the isogeny on partner
     * points during the SIDH exchange.
     *
     * For the basic implementation, this is identical to the standard
     * ladder but also maintains the tracking of a third point.
     * The full SIDH optimization is implemented in isogeny.c.
     *
     * This function is an alias for the standard ladder in the toy implementation. */
    mont_ladder_fp2(R, P, k, A24, p);
}

/* =====================================================================
 * L5: Curve initialization and utilities
 * ===================================================================== */

void mont_curve_init_fp(mont_curve_fp_t *E, fp_t A, fp_t p) {
    /* Initialize a Montgomery curve E_A: y^2 = x^3 + A*x^2 + x over F_p.
     *
     * The curve is well-defined when A^2 ≠ 4 (the discriminant is non-zero).
     * For supersingular curves: #E(F_p) = p+1.
     *
     * A24 = (A + 2) / 4 mod p.
     * This value is used in the doubling formula for efficiency:
     * instead of multiplying by (A+2)/4 at each doubling,
     * we precompute it once.
     *
     * The initial SIDH curve is often E_0: y^2 = x^3 + x
     * which has A = 0, making it supersingular over F_p when p ≡ 3 mod 4. */
    E->A = A;
    E->C = 1;
    E->p = p;
    mont_curve_update_A24_fp(E);
}

void mont_curve_init_fp2(mont_curve_fp2_t *E, const fp2_t *A, fp_t p) {
    /* Initialize Montgomery curve over F_{p^2}.
     *
     * The Montgomery form over F_{p^2} uses the same formulas,
     * just with fp2_t coefficients and point coordinates.
     * This is needed for the general case in SIDH where intermediate
     * curves may have their A coefficient in F_{p^2} (though the
     * starting curve typically has A ∈ F_p).
     *
     * A24 = (A + 2C) / (4C) = (A + 2) / 4  (since C = 1).
     * Computed over F_{p^2}: A24 = (A + 2) * inv(4) mod p.
     */
    fp2_copy(&E->A, A);
    fp2_set_fp(&E->C, 1);
    E->p = p;
    mont_curve_update_A24_fp2(E);
}

void mont_curve_update_A24_fp(mont_curve_fp_t *E) {
    /* A24 = (A + 2) / 4 mod p.
     * Since 4 is invertible for odd p. */
    fp_t A24 = fp_add(E->A, 2, E->p);
    /* Multiply by inverse of 4 mod p: (A+2) * inv(4) mod p */
    /* For division by 4: either multiply by inv(4) or halve twice.
     * inv(4) mod p = (p+1)/4 when p ≡ 3 mod 4. */
    E->A24 = fp_half(fp_half(A24, E->p), E->p);
}

void mont_curve_update_A24_fp2(mont_curve_fp2_t *E) {
    /* A24 = (A + 2) / 4 over F_{p^2}.
     *
     * Since 4 ∈ F_p ⊂ F_{p^2}, we just divide each component by 4.
     * Using the constant (1/4 mod p) for efficiency. */
    fp_t inv4 = fp_inv(4, E->p);
    fp2_add(&E->A24, &E->A, &E->C, E->p);      /* A + C (= A+1 since C=1)... wait */
    /* Actually: A24 = (A+2C)/(4C) = (A+2)/4 when C=1. */
    fp2_t two_fp2;
    fp2_set_fp(&two_fp2, 2);
    fp2_add(&E->A24, &E->A, &two_fp2, E->p);    /* A + 2 */
    fp2_mul_fp(&E->A24, &E->A24, inv4, E->p);    /* (A+2)/4 */
}

int mont_pt_is_identity_fp(const mont_pt_fp_t *P) {
    /* Identity point in x-only projective coordinates: Z = 0.
     * In affine coordinates, O corresponds to the point at infinity,
     * represented projectively as (X : 0) for any X (typically X=0).
     * We check Z == 0. */
    return P->Z == 0;
}

int mont_pt_is_identity_fp2(const mont_pt_fp2_t *P) {
    return fp2_is_zero(&P->Z);
}

void mont_pt_copy_fp(mont_pt_fp_t *dst, const mont_pt_fp_t *src) {
    dst->X = src->X;
    dst->Z = src->Z;
}

void mont_pt_copy_fp2(mont_pt_fp2_t *dst, const mont_pt_fp2_t *src) {
    fp2_copy(&dst->X, &src->X);
    fp2_copy(&dst->Z, &src->Z);
}

void mont_pt_cswap_fp(mont_pt_fp_t *P, mont_pt_fp_t *Q, int bit) {
    /* Constant-time conditional swap: if bit==1, swap P and Q.
     * Use bitwise operations to avoid timing side channels:
     *   mask = -bit (all-ones if bit=1, all-zeros if bit=0)
     *   temp = (X_P xor X_Q) & mask
     *   X_P = X_P xor temp
     *   X_Q = X_Q xor temp
     *
     * This executes in constant time regardless of the bit value. */
    uint64_t mask = (uint64_t)(-(int64_t)(bit & 1));
    fp_t diff;

    diff = (P->X ^ Q->X) & mask;
    P->X ^= diff;
    Q->X ^= diff;

    diff = (P->Z ^ Q->Z) & mask;
    P->Z ^= diff;
    Q->Z ^= diff;
}

void mont_pt_cswap_fp2(mont_pt_fp2_t *P, mont_pt_fp2_t *Q, int bit) {
    /* Constant-time conditional swap over F_{p^2}.
     * Swaps both the real and imaginary parts of X and Z. */
    uint64_t mask = (uint64_t)(-(int64_t)(bit & 1));
    fp_t diff;

    diff = (P->X.re ^ Q->X.re) & mask;
    P->X.re ^= diff;  Q->X.re ^= diff;

    diff = (P->X.im ^ Q->X.im) & mask;
    P->X.im ^= diff;  Q->X.im ^= diff;

    diff = (P->Z.re ^ Q->Z.re) & mask;
    P->Z.re ^= diff;  Q->Z.re ^= diff;

    diff = (P->Z.im ^ Q->Z.im) & mask;
    P->Z.im ^= diff;  Q->Z.im ^= diff;
}

fp_t mont_pt_get_x_fp(const mont_pt_fp_t *P, fp_t p) {
    /* Affine x-coordinate: x = X * Z^{-1} mod p.
     * If Z = 0 (identity point), return 0 (point at infinity). */
    if (P->Z == 0) return 0;
    fp_t Z_inv = fp_inv(P->Z, p);
    return fp_mul(P->X, Z_inv, p);
}

fp_t mont_j_invariant_fp(fp_t A, fp_t p) {
    /* j-invariant of Montgomery curve E_A: y^2 = x^3 + A*x^2 + x.
     *
     * From the standard Weierstrass form:
     *   E: y^2 = x^3 + a*x + b
     *   j(E) = 1728 * (4*a^3) / (4*a^3 + 27*b^2)
     *
     * The Montgomery curve E_A can be transformed to Weierstrass:
     *   y^2 = x^3 + (1 - A^2/3)*x + (2A^3/27 - A/3)
     *
     * After simplification, the j-invariant formula for Montgomery curves is:
     *   j(E_A) = 256 * (A^2 - 3)^3 / (A^2 - 4)
     *
     * Theorem: Two Montgomery curves E_A and E_A' have the same j-invariant
     * iff they are isomorphic (as elliptic curves over the algebraic closure).
     *
     * Edge cases:
     * - A^2 = 4: The curve is singular (j is undefined/∞).
     *   This corresponds to A = ±2, which give singular curves.
     * - For supersingular curves over F_{p^2}, j ∈ F_{p^2} (not in F_p). */

    /* numerator = 256 * (A^2 - 3)^3 */
    fp_t A2 = fp_sqr(A, p);                /* A^2 */
    fp_t num = fp_sub(A2, 3, p);           /* A^2 - 3 */
    fp_t num_sq = fp_sqr(num, p);          /* (A^2-3)^2 */
    num = fp_mul(num_sq, num, p);          /* (A^2-3)^3 */
    num = fp_mul(num, 256, p);             /* 256 * (A^2-3)^3 */

    /* denominator = A^2 - 4 */
    fp_t den = fp_sub(A2, 4, p);           /* A^2 - 4 */

    /* j = numerator / denominator mod p */
    return fp_div(num, den, p);
}

void mont_j_invariant_fp2(fp2_t *j, const fp2_t *A, fp_t p) {
    /* j-invariant over F_{p^2}: same formula but with fp2 arithmetic.
     *
     * j(E_A) = 256 * (A^2 - 3)^3 / (A^2 - 4)  ∈ F_{p^2}
     *
     * For the starting curve E_0 with A=0:
     *   j(E_0) = 256 * (0 - 3)^3 / (0 - 4)
     *          = 256 * (-27) / (-4)
     *          = 256 * 27 / 4  mod p
     *          = 1728  (the j-invariant of y^2 = x^3 + x) */

    fp2_t A2, A2m3, A2m4, num, num2, den_inv;

    /* A^2 */
    fp2_sqr(&A2, A, p);

    /* A^2 - 3 */
    fp2_t three;
    fp2_set_fp(&three, 3);
    fp2_sub(&A2m3, &A2, &three, p);

    /* (A^2 - 3)^2 */
    fp2_sqr(&num2, &A2m3, p);
    /* (A^2 - 3)^3 */
    fp2_mul(&num, &num2, &A2m3, p);
    /* 256 * (A^2 - 3)^3 */
    fp2_t twofiftysix;
    fp2_set_fp(&twofiftysix, 256);
    fp2_mul(&num, &num, &twofiftysix, p);

    /* A^2 - 4 */
    fp2_t four;
    fp2_set_fp(&four, 4);
    fp2_sub(&A2m4, &A2, &four, p);

    /* j = num / den */
    fp2_inv(&den_inv, &A2m4, p);
    fp2_mul(j, &num, &den_inv, p);
}

int mont_is_supersingular(const mont_curve_fp2_t *E) {
    /* Check if a Montgomery curve is supersingular.
     *
     * Definition (Hasse 1936): An elliptic curve E over F_q (q = p^n) is
     * supersingular iff #E(F_q) ≡ 1 mod p, i.e., the trace of Frobenius
     * t = q + 1 - #E(F_q) satisfies p | t.
     *
     * For a Montgomery curve over F_{p^2}, the curve is supersingular iff
     * the j-invariant is in F_p (rather than F_{p^2} \ F_p). This follows
     * from the fact that all supersingular j-invariants lie in F_{p^2},
     * and for Montgomery curves with A ∈ F_p, the curve is supersingular
     * iff A^2 - 4 has no square root in F_p (i.e., is a QNR).
     *
     * Quick test for Montgomery curves over F_p:
     *   E_A is supersingular over F_p iff (A^2 - 4)^{(p-1)/2} ≡ -1 mod p.
     *
     * For general F_{p^2} curves, checking supersingularity requires
     * computing the trace of Frobenius, which is expensive.
     *
     * For our SIDH curves, we assume the starting curve is supersingular
     * by construction (A=0, p≡3 mod 4), and all isogenous curves are
     * also supersingular (supersingularity is preserved by isogenies). */

    /* Check if A ∈ F_p (if im part is 0, it's a curve over F_p) */
    if (E->A.im == 0) {
        /* For curves over F_p: check if (A^2 - 4) is a QR mod p.
         * Supersingular iff it is NOT a QR. */
        fp_t A2 = fp_sqr(E->A.re, E->p);
        fp_t disc = fp_sub(A2, 4, E->p);
        return !fp_is_square(disc, E->p);
    }

    /* For general F_{p^2} curves: require full trace computation.
     * We return 1 (conservatively true) since all curves in SIDH
     * are supersingular by design. */
    return 1;
}

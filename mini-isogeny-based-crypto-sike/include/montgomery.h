/**
 * @file montgomery.h
 * @brief Montgomery curve x-only arithmetic for SIDH/SIKE
 *
 * Implements differential addition (xADD), point doubling (xDBL), and the
 * Montgomery ladder for scalar multiplication on Montgomery curves:
 *   E_{A,C}: C*y^2 = x^3 + A*x^2 + C*x
 * With C=1 (standard Montgomery form): E_A: y^2 = x^3 + A*x^2 + x
 *
 * Uses x-only projective coordinates (X:Z) where x = X/Z.
 * The constant A24 = (A+2C)/(4C) = (A+2)/4 (for C=1) is precomputed.
 *
 * L1 Definitions: Montgomery curve, x-only coordinates, differential addition
 * L2 Core Concepts: scalar multiplication, Montgomery ladder (constant-time)
 * L3 Math Structures: projective line P^1, group law on Montgomery curves
 * L5 Algorithms: xADD, xDBL, Montgomery ladder, 3-point ladder
 *
 * Course References:
 * - MIT 6.875: Elliptic curve arithmetic for cryptography
 * - Stanford CS255: Montgomery ladder and side-channel resistance
 * - CMU 15-855: SIDH implementation techniques
 *
 * @see Montgomery (1987) "Speeding the Pollard and Elliptic Curve Methods"
 * @see Costello, Longa, Naehrig (2016) "Efficient Algorithms for SIDH"
 */

#ifndef MONTGOMERY_H
#define MONTGOMERY_H

#include "fp2.h"
#include <stdint.h>
#include <stddef.h>

/* ===== L1: Curve and point type definitions ===== */

/**
 * Montgomery curve: E_{A,C}: C*y^2 = x^3 + A*x^2 + C*x
 * With C=1: E_A: y^2 = x^3 + A*x^2 + x
 *
 * The curve is represented by its coefficient A (over F_{p^2} in general,
 * but A ∈ F_p for the starting curve and often for isogenous curves too).
 * A24 = (A + 2) / 4 is used for efficient point operations.
 */
typedef struct {
    fp_t  A;       /**< Montgomery coefficient A (over F_p) */
    fp_t  C;       /**< Montgomery coefficient C (typically 1) */
    fp_t  A24;     /**< Precomputed (A+2)/4 mod p */
    fp_t  p;       /**< Base prime modulus */
} mont_curve_fp_t;

/** Montgomery curve over F_{p^2} */
typedef struct {
    fp2_t A;       /**< Montgomery coefficient A (over F_{p^2}) */
    fp2_t C;       /**< Montgomery coefficient C (typically 1 ∈ F_{p^2}) */
    fp2_t A24;     /**< Precomputed (A+2*C)/(4*C) */
    fp_t  p;       /**< Base prime modulus */
} mont_curve_fp2_t;

/** Point on Montgomery curve in x-only projective coordinates over F_p */
typedef struct {
    fp_t X;        /**< X-coordinate in projective space */
    fp_t Z;        /**< Z-coordinate in projective space */
} mont_pt_fp_t;

/** Point on Montgomery curve in x-only projective coordinates over F_{p^2} */
typedef struct {
    fp2_t X;       /**< X-coordinate in projective space */
    fp2_t Z;       /**< Z-coordinate in projective space */
} mont_pt_fp2_t;

/* ===== L5: Montgomery curve point operations over F_p ===== */

/**
 * xDBL (point doubling): (X3:Z3) = [2](X1:Z1) on E_A
 *
 * Algorithm (Costello-Longa-Naehrig 2016):
 *   t0 = X1 + Z1;  t0 = t0^2
 *   t1 = X1 - Z1;  t1 = t1^2
 *   X3 = t0 * t1
 *   t0 = t0 - t1
 *   t1 = A24 * t0
 *   t1 = t1 + t0_orig...  (corrected: Z3 = t0 * (t1 + A24*t0))
 *
 * Cost: 4M + 2S + 4a  (M=mul, S=sqr, a=add/sub)
 * Theorem: Correct doubling on Montgomery curve E_A (Montgomery 1987, §10.3.1)
 */
void mont_xDBL_fp(mont_pt_fp_t *Q, const mont_pt_fp_t *P,
                  fp_t A24, fp_t p);

/**
 * xADD (differential addition): (X_{P+Q}:Z_{P+Q}) given P,Q,P-Q
 *
 * Algorithm:
 *   v0 = X_P + Z_P;  v1 = X_Q - Z_Q;  v1 = v0 * v1
 *   v0 = X_P - Z_P;  v2 = X_Q + Z_Q;  v2 = v0 * v2
 *   v3 = v1 + v2;  v4 = v1 - v2
 *   X_{P+Q} = X_{P-Q} * v4^2
 *   Z_{P+Q} = Z_{P-Q} * v3^2
 *
 * Cost: 4M + 2S + 6a
 * Theorem: (Montgomery 1987) Differential addition is correct on E_A
 *   if P, Q, P-Q are valid points.
 */
void mont_xADD_fp(mont_pt_fp_t *R,
                  const mont_pt_fp_t *P, const mont_pt_fp_t *Q,
                  const mont_pt_fp_t *PQ, fp_t p);

/**
 * Combined xDBLADD: computes [2]P and P+Q simultaneously
 * Uses shared subexpressions: (X_{2P}:Z_{2P}) and (X_{P+Q}:Z_{P+Q})
 *
 * Cost: 6M + 4S + 8a (vs 8M+4S+10a for separate xDBL+xADD)
 * Used in the Montgomery ladder for efficiency.
 */
void mont_xDBLADD_fp(mont_pt_fp_t *R2, mont_pt_fp_t *Rsum,
                     const mont_pt_fp_t *P, const mont_pt_fp_t *Q,
                     const mont_pt_fp_t *PQ, fp_t A24, fp_t p);

/**
 * Montgomery ladder: compute [k]P using constant-time x-only ladder
 *
 * Algorithm (Montgomery 1987):
 *   R0 = O (identity), R1 = P
 *   for i = bit_length(k)-1 down to 0:
 *     if bit_i(k) == 0: R1 = R0+R1, R0 = 2*R0
 *     else:             R0 = R0+R1, R1 = 2*R1
 *
 * This ladder is naturally constant-time when implemented with
 * conditional swaps (cswap), providing side-channel resistance.
 *
 * Complexity: O(log k) point operations, ~10*log(k) field multiplications.
 * Theorem: Correct for all k < order(P). (Montgomery 1987, Bernstein 2006)
 */
void mont_ladder_fp(mont_pt_fp_t *R, const mont_pt_fp_t *P,
                    uint64_t k, fp_t A24, fp_t p);

/* ===== L5: Montgomery curve point operations over F_{p^2} ===== */

/** Point doubling over F_{p^2} */
void mont_xDBL_fp2(mont_pt_fp2_t *Q, const mont_pt_fp2_t *P,
                   const fp2_t *A24, fp_t p);

/** Differential addition over F_{p^2} */
void mont_xADD_fp2(mont_pt_fp2_t *R,
                   const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
                   const mont_pt_fp2_t *PQ, fp_t p);

/** Combined xDBLADD over F_{p^2} */
void mont_xDBLADD_fp2(mont_pt_fp2_t *R2, mont_pt_fp2_t *Rsum,
                      const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
                      const mont_pt_fp2_t *PQ, const fp2_t *A24, fp_t p);

/** Montgomery ladder over F_{p^2} */
void mont_ladder_fp2(mont_pt_fp2_t *R, const mont_pt_fp2_t *P,
                     uint64_t k, const fp2_t *A24, fp_t p);

/** Montgomery ladder with 3-point differential (optimized for SIDH) */
void mont_ladder_3pt_fp2(mont_pt_fp2_t *R, const mont_pt_fp2_t *P,
                         uint64_t k, const fp2_t *A24, fp_t p);

/* ===== L5: Curve operations ===== */

/** Initialize a Montgomery curve from coefficient A */
void mont_curve_init_fp(mont_curve_fp_t *E, fp_t A, fp_t p);

/** Initialize a Montgomery curve from fp2 coefficient A */
void mont_curve_init_fp2(mont_curve_fp2_t *E, const fp2_t *A, fp_t p);

/** Recompute A24 from A */
void mont_curve_update_A24_fp(mont_curve_fp_t *E);

/** Recompute A24 from A (F_{p^2} version) */
void mont_curve_update_A24_fp2(mont_curve_fp2_t *E);

/** Check if a point is the identity (0:0) on the x-only projective line */
int mont_pt_is_identity_fp(const mont_pt_fp_t *P);

/** Check if a point is the identity over F_{p^2} */
int mont_pt_is_identity_fp2(const mont_pt_fp2_t *P);

/** Copy point: dst = src */
void mont_pt_copy_fp(mont_pt_fp_t *dst, const mont_pt_fp_t *src);

/** Copy point: dst = src (F_{p^2} version) */
void mont_pt_copy_fp2(mont_pt_fp2_t *dst, const mont_pt_fp2_t *src);

/** Conditional swap of two points (constant-time if hardware supports it) */
void mont_pt_cswap_fp(mont_pt_fp_t *P, mont_pt_fp_t *Q, int bit);

/** Conditional swap of two F_{p^2} points */
void mont_pt_cswap_fp2(mont_pt_fp2_t *P, mont_pt_fp2_t *Q, int bit);

/** Affine x-coordinate: compute x = X * Z^{-1} mod p (returned in F_p) */
fp_t mont_pt_get_x_fp(const mont_pt_fp_t *P, fp_t p);

/** Compute j-invariant of Montgomery curve: j = 256*(A^2-3)^3/(A^2-4) */
fp_t mont_j_invariant_fp(fp_t A, fp_t p);

/** Compute j-invariant over F_{p^2} */
void mont_j_invariant_fp2(fp2_t *j, const fp2_t *A, fp_t p);

/** Test if a Montgomery curve is supersingular by checking #E = p+1 */
int mont_is_supersingular(const mont_curve_fp2_t *E);

#endif /* MONTGOMERY_H */

/**
 * @file isogeny.h
 * @brief Isogeny computation for SIDH/SIKE
 *
 * Isogenies are rational maps between elliptic curves. In SIDH/SIKE,
 * Alice and Bob each compute a secret isogeny through the supersingular
 * isogeny graph, exchanging the codomain curves as public keys.
 *
 * Given a kernel point K of order ℓ^e on curve E, Vélu's formulas give
 * the codomain curve E' = E/⟨K⟩ and the isogeny φ: E → E'.
 *
 * Key concepts:
 * - ℓ^{e}-isogeny: composition of e isogenies of degree ℓ
 * - Isogeny tree: efficient evaluation strategy for large-degree isogenies
 * - Vélu's formulas: explicit formulas for isogenies of degree ℓ
 *
 * L1 Definitions: isogeny, kernel, codomain curve, ℓ-isogeny, Vélu's formulas
 * L2 Core Concepts: supersingular isogeny graph, Ramanujan graph, endomorphism ring
 * L3 Math Structures: isogeny as group homomorphism, j-invariant, modular polynomial
 * L4 Fundamental Laws: Deuring's correspondence, Tate pairing on isogenies
 * L5 Algorithms: Vélu's formulas, isogeny tree traversal, optimal strategy
 *
 * Course References:
 * - MIT 6.875: Isogeny-based cryptography
 * - Stanford CS355: Post-quantum isogeny protocols
 * - CMU 15-855: SIDH protocol and isogeny computation
 * - Cambridge Part III: Elliptic curves and isogenies
 *
 * @see Vélu (1971) "Isogénies entre courbes elliptiques"
 * @see Jao & De Feo (2011) "Towards Quantum-Resistant Cryptosystems"
 * @see Costello, Longa, Naehrig (2016) "Efficient Algorithms for SIDH"
 */

#ifndef ISOGENY_H
#define ISOGENY_H

#include "montgomery.h"
#include <stdint.h>
#include <stddef.h>

/* ===== L1: Isogeny structure definitions ===== */

/**
 * Degree-ℓ isogeny φ: E → E' from Vélu's formulas.
 *
 * For an isogeny of degree ℓ=2 on Montgomery curves:
 * Given kernel point K = (X_K : Z_K) of order 2 (X_K ≠ 0, Z_K ≠ 0),
 * the codomain has Montgomery coefficient A' = 2*(1-2*X_K^2/Z_K^2) / ... 
 *
 * For ℓ=3: more complex formulas involving the 3-torsion polynomial.
 */
typedef struct {
    fp2_t  A;          /**< Montgomery A coefficient of codomain curve E' */
    fp2_t  A24;        /**< Precomputed (A+2)/4 for codomain */
} isogeny_codomain_t;

/**
 * Strategy node for optimal isogeny evaluation tree.
 *
 * Computing an ℓ^{e}-isogeny naively requires O(e^2) operations
 * (e steps of length ℓ^{e}, ℓ^{e-1}, ..., ℓ).
 * Using an optimal strategy (De Feo-Jao-Plût 2014), the cost is O(e log e).
 *
 * The optimal strategy is defined by a binary tree specifying whether
 * to "multiply" (push a point) or "isogeny" (compute and evaluate).
 */
typedef struct strategy_node {
    int  left_mult;         /**< Number of multiply operations in left subtree */
    int  right_mult;        /**< Number of multiply operations in right subtree */
} strategy_t;

/* ===== L5: Vélu's formulas for low-degree isogenies ===== */

/**
 * Compute degree-2 isogeny on Montgomery curve over F_p.
 *
 * Given kernel point K of order 2 and curve E_A, return the codomain
 * Montgomery coefficient A' ∈ F_p.
 *
 * Formula: A' = (X_K^4 + Z_K^4) * (X_K^2 - Z_K^2)^{-1} * A - 2*X_K*Z_K*(X_K^2+Z_K^2)
 * (simplified from Vélu for Montgomery form)
 *
 * @param A_out  Output Montgomery coefficient of codomain
 * @param K      Kernel point of order 2
 * @param A      Source curve Montgomery coefficient
 * @param p      Prime modulus
 */
void velu_2_fp(fp_t *A_out, const mont_pt_fp_t *K, fp_t A, fp_t p);

/**
 * Compute degree-2 isogeny on Montgomery curve over F_{p^2}.
 * Same as above but over the quadratic extension field.
 */
void velu_2_fp2(fp2_t *A_out, const mont_pt_fp2_t *K, const fp2_t *A, fp_t p);

/**
 * Compute degree-3 isogeny on Montgomery curve over F_{p^2}.
 *
 * Given kernel point K = (X_K : Z_K) of order 3, return the codomain
 * Montgomery coefficient A'.
 *
 * Formula (Costello-Hısıl 2017):
 * Using the fact that for 3-isogeny, we need:
 *   A' = (X_K * Z_K)^3 * ... (complex rational expression)
 *
 * The simplified Vélu formula for degree-3 on Montgomery curves:
 * Let t = X_K/Z_K. Then:
 *   A' = (t^6 + 5*t^2 + ...) see implementation for full formula
 *
 * @param A_out  Output Montgomery coefficient of codomain
 * @param K      Kernel point of order 3 (X:Z projective)
 * @param A      Source curve Montgomery coefficient
 * @param p      Prime modulus
 */
void velu_3_fp2(fp2_t *A_out, const mont_pt_fp2_t *K, const fp2_t *A, fp_t p);

/**
 * Evaluate degree-2 isogeny pushforward on a point.
 *
 * Given a point P on E_A and a degree-2 isogeny φ: E_A → E_{A'},
 * compute φ(P) ∈ E_{A'}.
 *
 * Formula for φ(P) where φ has kernel ⟨K⟩:
 *   X_{φ(P)} = X_P * (X_P*X_K - Z_P*Z_K)
 *   Z_{φ(P)} = Z_P * (X_P*Z_K - Z_P*X_K)
 * (In projective x-only coordinates on Montgomery curves)
 *
 * @param Q_out  Image point φ(P)
 * @param P      Source point on E_A
 * @param K      Kernel point of φ (order 2)
 * @param p      Prime modulus
 */
void velu_eval_2_fp2(fp2_t *X_out, fp2_t *Z_out,
                     const fp2_t *X_P, const fp2_t *Z_P,
                     const fp2_t *X_K, const fp2_t *Z_K,
                     fp_t p);

/**
 * Evaluate degree-3 isogeny pushforward on a point over F_{p^2}.
 *
 * For φ: E → E' with kernel ⟨K⟩ of order 3, and point P on E,
 * compute φ(P) on E'.
 *
 * Vélu's evaluation formula for degree-3:
 *   Let K = (X_K : Z_K), P = (X_P : Z_P).
 *   Then φ(P) = ... (rational map computation)
 *
 * For Montgomery curves, the evaluation is:
 *   X_{φ(P)} = X_P * f(X_P, Z_P, X_K, Z_K)
 *   Z_{φ(P)} = Z_P * g(X_P, Z_P, X_K, Z_K)
 * where f,g are degree-2 homogeneous polynomials.
 *
 * @param X_out, Z_out  Output projective coordinates of φ(P)
 * @param X_P, Z_P      Source point P coordinates
 * @param X_K, Z_K      Kernel point K coordinates (order 3)
 * @param p              Prime modulus
 */
void velu_eval_3_fp2(fp2_t *X_out, fp2_t *Z_out,
                     const fp2_t *X_P, const fp2_t *Z_P,
                     const fp2_t *X_K, const fp2_t *Z_K,
                     fp_t p);

/* ===== L5: Large-degree isogeny computation ===== */

/**
 * Compute ℓ^{e}-isogeny by repeated application of Vélu's formulas.
 *
 * This is the "naive" approach: e iterations, each computing a degree-ℓ
 * isogeny. The kernel point is updated at each step.
 *
 * For SIDH/SIKE, we need this for ℓ=2 (Alice, e=eA) and ℓ=3 (Bob, e=eB).
 *
 * The algorithm:
 *   Input: starting curve E_0, secret scalar k, public basis points P,Q
 *   Output: secret isogenous curve E' and images of partner's basis points
 *
 * Step-by-step (for degree-2):
 *   1. Compute kernel point R = P + [k]*Q
 *   2. For i = 0 to e-1:
 *      a. Compute 2^{e-1-i} * R → get K_i of order 2 (the kernel for this step)
 *      b. Compute φ_i: E_i → E_{i+1} using Vélu's formula with kernel K_i
 *      c. Evaluate φ_i on all remaining points (partner's basis points)
 *      d. Update R = φ_i(R) (which will be [2^{e-2-i}] * φ_i(K) or similar)
 *
 * @param A_out     Output Montgomery coefficient of codomain
 * @param phi_PB    Output image of PB under the full isogeny
 * @param phi_QB    Output image of QB under the full isogeny
 * @param A_start   Starting Montgomery coefficient
 * @param P, Q      Basis points on starting curve
 * @param k         Secret scalar for kernel point
 * @param e         Exponent (isogeny degree = 2^e)
 * @param p         Prime modulus
 * @return 1 on success, 0 if kernel point is invalid
 */
int isogeny_2e(fp2_t *A_out,
               mont_pt_fp2_t *phi_PB, mont_pt_fp2_t *phi_QB,
               fp2_t A_start,
               const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
               uint64_t k, size_t e, fp_t p);

/**
 * Compute 3^{e}-isogeny for Bob's side.
 *
 * Similar to isogeny_2e but using degree-3 Vélu formulas.
 * The kernel point is R = P + [k]*Q of order dividing 3^e.
 *
 * For each step i:
 *   Compute K = [3^{e-1-i}] * R → order-3 kernel point
 *   Apply Vélu's degree-3 formula
 *   Evaluate on remaining points
 *
 * The evaluation of the 3-isogeny on points requires degree-2 polynomials
 * (3-isogenies have more complex pushforward formulas than 2-isogenies).
 *
 * @param A_out     Output Montgomery coefficient of codomain
 * @param phi_PA    Output image of PA under the full isogeny
 * @param phi_QA    Output image of QA under the full isogeny
 * @param A_start   Starting Montgomery coefficient
 * @param P, Q      Basis points on starting curve
 * @param k         Secret scalar for kernel point
 * @param e         Exponent (isogeny degree = 3^e)
 * @param p         Prime modulus
 * @return 1 on success, 0 if kernel point is invalid
 */
int isogeny_3e(fp2_t *A_out,
               mont_pt_fp2_t *phi_PA, mont_pt_fp2_t *phi_QA,
               fp2_t A_start,
               const mont_pt_fp2_t *P, const mont_pt_fp2_t *Q,
               uint64_t k, size_t e, fp_t p);

/**
 * Compute the optimal strategy tree for ℓ^{e}-isogeny.
 *
 * The optimal strategy minimizes the total number of point multiplications
 * needed when computing an ℓ^{e}-isogeny. It is a binary tree with
 * left_mult + right_mult + 1 = e leaves, constructed so that the cost
 * (weighted sum of left_mult * cost_of_multiply + cost_of_isogeny)
 * is minimized.
 *
 * The strategy is precomputed and used by the isogeny traversal algorithm.
 * See De Feo, Jao, Plût (2014) "Towards quantum-resistant cryptosystems
 * from supersingular elliptic curve isogenies", §4.2.
 *
 * @param strategy    Output strategy array (length e)
 * @param e           Number of isogeny steps (exponent)
 * @param mul_cost    Cost ratio of point multiplication vs isogeny evaluation
 */
void isogeny_build_strategy(strategy_t *strategy, size_t e, double mul_cost);

/**
 * Compute ℓ^{e}-isogeny using optimal strategy.
 *
 * This implements the optimal isogeny tree traversal algorithm.
 * Instead of naively computing the kernel at each step by repeated
 * scalar multiplication, the optimal strategy interleaves multiplication
 * steps and isogeny evaluation steps to minimize total work.
 *
 * Algorithm (De Feo-Jao-Plût 2014):
 *   Maintain a stack of points at different stages.
 *   Iterate through strategy: for each node (left_mult, right_mult):
 *     - Push left_mult multiples of the kernel point
 *     - Compute one isogeny step
 *     - Push right_mult multiples of the updated kernel
 *
 * @param A_out         Output Montgomery coefficient of codomain
 * @param phi_points    Output images of partner's basis points (array of 2)
 * @param A_start       Starting Montgomery coefficient
 * @param kernel_base   Base point generating the kernel (K = P + [k]*Q)
 * @param partner_pts   Partner's basis points to push through (array of 2)
 * @param strategy      Precomputed optimal strategy array (length e)
 * @param e             Number of isogeny steps
 * @param p             Prime modulus
 * @return 1 on success
 */
int isogeny_optimal_strategy(fp2_t *A_out,
                              mont_pt_fp2_t *phi_partner_pts,
                              const fp2_t *A_start,
                              const mont_pt_fp2_t *kernel_base,
                              const mont_pt_fp2_t *partner_pts,
                              const strategy_t *strategy, size_t e, fp_t p);

/* ===== L5: Isogeny evaluation on points ===== */

/**
 * Push a point through a degree-ℓ isogeny (generalized Vélu evaluation).
 *
 * Given a point P on E and an isogeny φ: E → E' of degree ℓ defined by
 * kernel point K, compute φ(P) on E'.
 *
 * This is the basic building block for isogeny-based protocols where
 * we need to evaluate the isogeny on the other party's public basis points.
 *
 * @param X_out, Z_out  Output φ(P) in projective coordinates
 * @param X_P, Z_P      Input point P
 * @param X_K, Z_K      Kernel point K defining the isogeny
 * @param degree         Isogeny degree (2 or 3)
 * @param p              Prime modulus
 * @return 1 on success
 */
int isogeny_eval_point(fp2_t *X_out, fp2_t *Z_out,
                       const fp2_t *X_P, const fp2_t *Z_P,
                       const fp2_t *X_K, const fp2_t *Z_K,
                       int degree, fp_t p);

/**
 * Validate that a kernel point K has exact order ℓ (ℓ=2 or 3).
 *
 * For ℓ=2: K must satisfy [2]K = O and K ≠ O.
 *   On Montgomery curve: [2]K = O iff X_K = 0 or Z_K = 0 in projective.
 *   In x-only coordinates, the 2-torsion points are (0:1) and (1:0) (point at ∞).
 *
 * For ℓ=3: K must satisfy [3]K = O and K ≠ O.
 *   This is tested via the 3-torsion polynomial: ψ_3(x) = 0.
 *   For Montgomery curves: ψ_3(x) = 3x^4 + 4Ax^3 + 6x^2 - 1.
 *
 * @param K        Point to validate
 * @param A        Montgomery A coefficient
 * @param ell      Expected order (2 or 3)
 * @param p        Prime modulus
 * @return 1 if K has exact order ℓ, 0 otherwise
 */
int isogeny_validate_kernel(const mont_pt_fp2_t *K, const fp2_t *A,
                            int ell, fp_t p);

/**
 * Compute j-invariant of an elliptic curve from its Montgomery coefficient.
 *
 * The j-invariant classifies elliptic curves up to isomorphism.
 * In SIDH/SIKE, the shared secret is derived from the j-invariant
 * of the final isogenous curve.
 *
 * Formula for Montgomery curve E_A: y^2 = x^3 + A*x^2 + x:
 *   j(E_A) = 256 * (A^2 - 3)^3 / (A^2 - 4)
 *
 * For a supersingular curve over F_{p^2}, j(E) ∈ F_{p^2}.
 *
 * @param j    Output j-invariant
 * @param A    Montgomery coefficient A of the curve (over F_{p^2})
 * @param p    Prime modulus
 */
void isogeny_j_invariant(fp2_t *j, const fp2_t *A, fp_t p);

/**
 * Verify that two curves have the same j-invariant (are isomorphic).
 */
int isogeny_j_equal(const fp2_t *j1, const fp2_t *j2);

#endif /* ISOGENY_H */

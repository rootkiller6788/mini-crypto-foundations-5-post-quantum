/**
 * sis.h — Short Integer Solution (SIS) Problem
 *
 * The SIS problem and its inhomogeneous variant (ISIS) form the foundation
 * of lattice-based cryptography. These are average-case problems whose hardness
 * is based on worst-case lattice problems via Ajtai's reduction.
 *
 * References:
 *   - Ajtai (STOC 1996): "Generating hard instances of lattice problems"
 *   - Micciancio & Regev (2007): "Worst-case to average-case reductions based
 *     on Gaussian measures"
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): "Trapdoors for hard
 *     lattices and new cryptographic constructions"
 *
 * Knowledge Coverage:
 *   L1: SIS_{n,m,q,β} definition, ISIS definition
 *   L2: Average-case hardness, parameter regimes, connection to SIVP/GapSVP
 *   L3: Norm constraints, modulus selection, dimension trade-offs
 *   L4: Ajtai's worst-case to average-case reduction theorem
 *   L6: SIS canonical problem, ISIS, Decisional SIS
 */

#ifndef SIS_H
#define SIS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "lattice.h"

/* ============================================================================
 * L1: SIS Problem Definition
 * ============================================================================
 *
 * Definition (SIS_{n,m,q,β}):
 *   Given a uniformly random matrix A ∈ ℤ_q^{n×m}, find a non-zero
 *   integer vector x ∈ ℤ^m such that:
 *     1. A·x ≡ 0 (mod q)
 *     2. 0 < ||x|| ≤ β
 *
 * Definition (ISIS_{n,m,q,β}):
 *   Given A ∈ ℤ_q^{n×m} and a syndrome u ∈ ℤ_q^n, find x ∈ ℤ^m such that:
 *     1. A·x ≡ u (mod q)
 *     2. ||x|| ≤ β
 *
 * Definition (Decisional SIS):
 *   Distinguish between (A, A·x mod q) for short x, and (A, u) for
 *   uniform u ∈ ℤ_q^n.
 */

/**
 * SIS parameter set. These parameters determine the concrete hardness
 * of the SIS instance and the security level.
 *
 * Parameter selection rules (L1-L2):
 *   - q ≥ β·√m: ensures SIS solutions exist (pigeonhole principle)
 *   - m > n·log q: ensures Ajtai function is compressing (hash property)
 *   - β ≪ q: short solution is non-trivial
 *
 * Typical parameters for 128-bit security:
 *   n=256, m=2048, q≈2^16, β≈2^15
 */
typedef struct {
    size_t  n;      /**< security parameter: rows of A (matrix width of A^T) */
    size_t  m;      /**< sample complexity: columns of A (m ≫ n) */
    int64_t q;      /**< modulus (typically prime power) */
    int64_t beta;   /**< norm bound: solution must satisfy 0 < ||x|| ≤ β */
    double  beta_l2; /**< L2 norm bound (for Gaussian regime) */
} sis_params_t;

/**
 * SIS problem instance: (A, params).
 * Problem: find x ≠ 0 with ||x|| ≤ β such that A·x ≡ 0 (mod q).
 */
typedef struct {
    modular_lattice_t *lattice;  /**< the q-ary lattice Λ_q^⊥(A) */
    sis_params_t       params;   /**< SIS parameters */
} sis_instance_t;

/**
 * ISIS problem instance: (A, u, params).
 * Problem: find x with ||x|| ≤ β such that A·x ≡ u (mod q).
 */
typedef struct {
    modular_lattice_t *lattice;  /**< the q-ary lattice Λ_q^⊥(A) */
    lattice_vector_t  *target;   /**< syndrome u ∈ ℤ_q^n */
    sis_params_t       params;   /**< SIS parameters */
} isis_instance_t;

/**
 * SIS solution: a short vector x satisfying A·x ≡ 0 (mod q).
 *
 * The trivial solution x = 0 is always excluded.
 */
typedef struct {
    lattice_vector_t *x;         /**< solution vector */
    double            norm_l2;   /**< ||x||₂ */
    int64_t           norm_linf; /**< ||x||_∞ */
} sis_solution_t;

/* ============================================================================
 * L1-L2: SIS Parameter Selection and Security Estimation
 * ============================================================================
 */

/**
 * Validate SIS parameters for correctness and security.
 *
 * Checks (L1-L2):
 *   1. q > β·√m  (solution existence by pigeonhole)
 *   2. m > n·log₂(q)  (compression, collision resistance)
 *   3. n ≥ 100  (minimum security margin)
 *   4. β ≥ 1  (non-trivial solution)
 *
 * @return true if parameters are valid
 */
bool sis_params_validate(const sis_params_t *p);

/**
 * Estimate the bit-security of SIS parameters against known attacks.
 *
 * Attacks considered (L2, L5):
 *   - Lattice basis reduction (BKZ with blocksize b):
 *     Cost ≈ 2^(0.292·b) for sieving in dimension b
 *   - Combinatorial (birthday) attacks: Cost ≈ 2^(m/2)
 *
 * The BKZ attack parameter b is estimated from:
 *   β/√m ≈ δ₀^b · q^(n/m)  where δ₀ ≈ (b/(2πe))^(1/(2(b-1))) · (πb)^(1/b)
 *
 * @return estimated security level in bits (log₂ of attack cost)
 */
double sis_estimate_security_bits(const sis_params_t *p);

/**
 * Select secure SIS parameters for a target security level.
 *
 * Uses heuristic parameter selection based on:
 *   - m ≈ n·log q / log β  (collision resistance)
 *   - q ≈ β·√m  (pigeonhole principle, tight)
 *
 * @param target_bits  Desired security level (e.g., 128)
 * @param p            Output: selected parameters
 * @return 0 on success
 */
int sis_select_params(int target_bits, sis_params_t *p);

/**
 * Create an SIS problem instance with random A.
 *
 * Complexity: O(n·m) for matrix generation.
 *
 * @param p      Validated SIS parameters
 * @return initialized SIS instance
 */
sis_instance_t *sis_instance_create(const sis_params_t *p);

/**
 * Create an ISIS problem instance with random A and random target u.
 *
 * Complexity: O(n·m).
 *
 * @param p      Validated SIS parameters
 * @return initialized ISIS instance
 */
isis_instance_t *isis_instance_create(const sis_params_t *p);

/**
 * Create an ISIS instance with a specific target u.
 *
 * Complexity: O(n·m).
 */
isis_instance_t *isis_instance_create_with_target(const sis_params_t *p,
                                                    const lattice_vector_t *u);

/** Free SIS instance */
void sis_instance_free(sis_instance_t *inst);

/** Free ISIS instance */
void isis_instance_free(isis_instance_t *inst);

/** Free SIS solution */
void sis_solution_free(sis_solution_t *sol);

/* ============================================================================
 * L4: Ajtai's Worst-Case to Average-Case Reduction
 * ============================================================================
 *
 * Theorem (Ajtai 1996, informal):
 *   For appropriate parameters, if there exists a polynomial-time algorithm
 *   that solves SIS_{n,m,q,β} with non-negligible probability over the
 *   random choice of A, then there exists a polynomial-time algorithm that
 *   solves SIVP_γ (or GapSVP_γ) in the worst case for γ = poly(n).
 *
 * This is the fundamental security guarantee of SIS-based cryptography:
 * breaking SIS on average implies solving worst-case lattice problems.
 *
 * The reduction uses Gaussian sampling techniques: given a worst-case
 * lattice basis, the reduction generates random SIS instances and uses
 * the SIS oracle to find short vectors, which combine to produce short
 * independent lattice vectors.
 */

/**
 * Verify the Ajtai reduction guarantee for given parameters.
 *
 * Checks that the SIS parameters are in the regime where Ajtai's
 * reduction applies (informally: q ≥ β·ω(√n log n)).
 *
 * @return true if Ajtai reduction is known to apply
 */
bool sis_ajtai_reduction_applies(const sis_params_t *p);

/**
 * Compute the SIVP approximation factor γ implied by SIS parameters
 * via Ajtai's reduction:
 *   γ = O(β·√n)
 *
 * @return the worst-case approximation factor
 */
double sis_ajtai_sivp_factor(const sis_params_t *p);

/* ============================================================================
 * L5: SIS Solution Verification
 * ============================================================================
 */

/**
 * Verify an SIS solution:
 *   1. Check x ≠ 0 (non-trivial)
 *   2. Check A·x ≡ 0 (mod q)
 *   3. Check ||x||₂ ≤ β (if β > 0)
 *
 * Complexity: O(n·m) for matrix-vector multiply.
 *
 * @return true if valid SIS solution
 */
bool sis_verify_solution(const sis_instance_t *inst, const sis_solution_t *sol);

/**
 * Verify an ISIS solution:
 *   1. Check A·x ≡ u (mod q)
 *   2. Check ||x||₂ ≤ β
 *
 * Complexity: O(n·m).
 *
 * @return true if valid ISIS solution
 */
bool isis_verify_solution(const isis_instance_t *inst, const sis_solution_t *sol);

/**
 * Check if a given vector is short enough to qualify as SIS solution
 * (without checking the modular constraint).
 *
 * @return true if ||x||₂ ≤ β
 */
bool sis_check_norm_bound(const sis_params_t *p, const lattice_vector_t *x);

/**
 * Compute the expected number of SIS solutions for given parameters.
 *
 * Heuristically, the number of short vectors x ∈ ℤ^m with ||x|| ≤ β
 * is approximately the volume of the m-dimensional ball of radius β.
 * Among these, about q^n of them satisfy A·x ≡ 0 (mod q).
 *
 * Expected count ≈ vol(B_m(β)) / q^n
 *                ≈ (β·√(2πe/m))^m / q^n
 *
 * @return expected number of SIS solutions (exponential in m - n log_q(vol))
 */
double sis_expected_solution_count(const sis_params_t *p);

/**
 * The Ajtai function (SIS hash function family):
 *   f_A : {0,1}^m → ℤ_q^n
 *   f_A(x) = A·x (mod q)
 *
 * This is a compressing function when m > n·log₂(q).
 * Collision resistance follows from SIS hardness:
 * finding x ≠ x' with f_A(x) = f_A(x') gives A·(x-x') ≡ 0 (mod q),
 * and ||x-x'|| ≤ 2·||x|| is short.
 *
 * Complexity: O(n·m).
 *
 * @param L   Modular lattice (provides A)
 * @param x   Input vector x ∈ ℤ^m
 * @param y   Output: A·x mod q ∈ ℤ_q^n
 * @return 0 on success
 */
int sis_ajtai_hash(const modular_lattice_t *L,
                   const lattice_vector_t *x,
                   lattice_vector_t *y);

/**
 * Find a collision in the Ajtai function (for demonstration/testing).
 *
 * When m > n·log₂(q) + log₂(β), the pigeonhole principle guarantees
 * collisions exist. This function attempts to find one using
 * simple birthday method (for small parameters only).
 *
 * Complexity: O(2^(n·log q / 2)) for birthday attack.
 *
 * @return number of collisions found (0 if none, with current parameters)
 */
int sis_find_collision_birthday(const modular_lattice_t *L,
                                 lattice_vector_t *x1,
                                 lattice_vector_t *x2);

/* ============================================================================
 * L6: Canonical SIS Parameter Regimes
 * ============================================================================
 */

/**
 * Ring-SIS: a structured variant of SIS over polynomial rings.
 *
 * Definition (Ring-SIS_{n,m,q,β} over R = ℤ[x]/(x^n+1)):
 *   Given a = (a₁,...,a_m) ∈ R_q^m, find non-zero z = (z₁,...,z_m) ∈ R^m
 *   with ||z|| ≤ β such that ∑ a_i·z_i ≡ 0 (mod qR).
 *
 * Ring-SIS reduces storage from O(n·m) to O(m) via negacyclic structure,
 * and computation from O(n·m) to O(n·log n) via NTT.
 */

/**
 * Determine if parameters are suitable for the Ring-SIS optimization.
 * Requires q ≡ 1 (mod 2n) for NTT-friendly modulus.
 *
 * @return true if Ring-SIS variant is applicable
 */
bool sis_is_ring_suitable(size_t n, int64_t q);

/**
 * Compute the storage ratio improvement of Ring-SIS vs standard SIS:
 *   ratio = (n·m) / m = n
 *
 * @return storage improvement factor
 */
double sis_ring_storage_improvement(size_t n);

#endif /* SIS_H */

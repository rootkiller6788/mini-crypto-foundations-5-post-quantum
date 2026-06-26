/**
 * lattice.h — Integer Lattices for Post-Quantum Cryptography
 *
 * Defines the mathematical structures underlying lattice-based cryptography:
 * integer lattices Λ ⊂ ℤ^m, modular lattices over ℤ_q, basis representations,
 * and fundamental lattice quantities (determinant, successive minima, etc.).
 *
 * References:
 *   - Ajtai (1996): "Generating hard instances of lattice problems"
 *   - Micciancio & Regev (2007): "Worst-case to average-case reductions based on
 *     Gaussian measures"
 *   - Peikert (2016): "A decade of lattice cryptography"
 *
 * Knowledge Coverage:
 *   L1: Definition of lattice, basis, fundamental parallelepiped, determinant
 *   L2: Shortest vector problem (SVP), closest vector problem (CVP),
 *       short independent vectors problem (SIVP)
 *   L3: ℤ_q^n vector space, matrix operations over ℤ_q, Gram-Schmidt orthogonalization
 */

#ifndef LATTICE_H
#define LATTICE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ============================================================================
 * L1: Core Lattice Definitions
 * ============================================================================
 *
 * A lattice Λ is a discrete additive subgroup of ℝ^m. Equivalently, for a
 * basis B = [b₁|...|bₙ] ∈ ℝ^(m×n) with linearly independent columns:
 *     Λ = L(B) = { B·x : x ∈ ℤ^n }
 *
 * For cryptographic applications, we work with integer lattices modulo q:
 *     Λ_q^⊥(A) = { x ∈ ℤ^m : A·x ≡ 0 (mod q) }
 *     Λ_q^u(A) = { x ∈ ℤ^m : A·x ≡ u (mod q) }
 */

/** Maximum lattice dimension for practical cryptography (n ≤ 1024, m ≤ 8192) */
#define LATTICE_MAX_N 1024
#define LATTICE_MAX_M 8192
#define LATTICE_MAX_MODULUS_BITS 64

/**
 * Lattice basis vector stored as int64_t array.
 * Each basis vector b_i ∈ ℤ^m.
 */
typedef struct {
    int64_t *coeffs;    /**< coefficients of the vector */
    size_t   dim;       /**< dimension m (ambient space) */
} lattice_vector_t;

/**
 * Lattice basis B = [b₁|b₂|...|bₙ] stored as n vectors in ℤ^m.
 * n = rank (lattice dimension), m = ambient dimension.
 */
typedef struct {
    lattice_vector_t **basis_vectors; /**< array of n basis vectors */
    size_t             n;             /**< lattice dimension (rank) */
    size_t             m;             /**< ambient dimension */
} lattice_basis_t;

/**
 * Modular lattice Λ_q^⊥(A) defined by matrix A ∈ ℤ_q^(n×m).
 *
 * Definition (L1): Λ_q^⊥(A) = { x ∈ ℤ^m : A·x ≡ 0 (mod q) }
 *
 * This is the q-ary lattice whose points are the kernel of A modulo q.
 * The SIS problem asks: find a short non-zero vector in this lattice.
 */
typedef struct {
    int64_t **A;        /**< matrix A of size n × m, entries in [0, q-1] */
    size_t    n;        /**< number of rows (equations) */
    size_t    m;        /**< number of columns (variables) */
    int64_t   q;        /**< modulus */
    int64_t   beta;     /**< short vector norm bound for SIS */
} modular_lattice_t;

/**
 * Fundamental parallelepiped P(B) = { B·x : x ∈ [0,1)^n }.
 * Its volume equals |det(Λ)| = sqrt(det(B^T B)).
 *
 * For full-rank lattices (m=n): det(Λ) = |det(B)|
 * For q-ary lattices: det(Λ_q^⊥(A)) = q^n (with high probability)
 */
typedef struct {
    double   volume;
    double   packing_radius;    /**< half the length of shortest vector */
    double   covering_radius;   /**< maximum distance from any point to lattice */
} lattice_geometry_t;

/* ============================================================================
 * L2: Core Lattice Problems (Computational)
 * ============================================================================
 *
 * These problems form the hardness foundation for lattice-based crypto.
 * All are believed to be hard even for quantum computers.
 */

/**
 * GapSVP_γ: Approximate Shortest Vector Problem with gap factor γ.
 * Given a lattice basis B and a real d > 0, distinguish between:
 *   - YES instance: λ₁(Λ) ≤ d
 *   - NO  instance: λ₁(Λ) > γ·d
 * where λ₁(Λ) is the length of the shortest non-zero vector in Λ.
 */

/**
 * SIVP_γ: Short Independent Vectors Problem.
 * Given a lattice basis B of dimension n, find n linearly independent
 * lattice vectors all of length ≤ γ·λ_n(Λ).
 * This is the problem used in Ajtai's worst-case to average-case reduction.
 *
 * @param basis  Input lattice basis
 * @param gamma  Approximation factor
 * @param out    Output array of n independent short vectors
 * @return true if SIVP solution found
 */
bool lattice_sivp_solve(const lattice_basis_t *basis, double gamma,
                        lattice_vector_t **out);

/**
 * BDD (Bounded Distance Decoding): Given a lattice basis B and a target
 * point t with guarantee dist(t, Λ) < λ₁/(2γ), find the closest lattice point.
 * This underlies the GPV signature scheme security.
 */

/* ============================================================================
 * L3: ℤ_q Vector/Matrix Operations
 * ============================================================================
 *
 * All operations are performed modulo q. We use centered representation
 * with coefficients in (-q/2, q/2] for norm computations.
 */

/**
 * Initialize a zero vector of given dimension.
 * Complexity: O(m) time, O(m) space.
 */
lattice_vector_t *lattice_vector_alloc(size_t dim);

/** Free a lattice vector */
void lattice_vector_free(lattice_vector_t *v);

/**
 * Copy vector: dst = src. Returns 0 on success.
 */
int lattice_vector_copy(lattice_vector_t *dst, const lattice_vector_t *src);

/**
 * Euclidean norm ||v||₂ = sqrt(∑ v_i²).
 * Complexity: O(m).
 */
double lattice_vector_norm_l2(const lattice_vector_t *v);

/**
 * Infinity norm ||v||_∞ = max_i |v_i|.
 * Complexity: O(m).
 */
int64_t lattice_vector_norm_linf(const lattice_vector_t *v);

/**
 * Dot product ⟨u, v⟩ over ℤ (no modular reduction).
 * Complexity: O(m).
 */
int64_t lattice_vector_dot(const lattice_vector_t *u, const lattice_vector_t *v);

/**
 * Add vectors: res = u + v (over ℤ, no modular reduction).
 * Complexity: O(m).
 */
int lattice_vector_add(lattice_vector_t *res,
                       const lattice_vector_t *u, const lattice_vector_t *v);

/**
 * Scalar multiply: res = c * v (over ℤ).
 * Complexity: O(m).
 */
int lattice_vector_scale(lattice_vector_t *res, int64_t c,
                         const lattice_vector_t *v);

/**
 * Initialize a lattice basis of dimension n × m.
 */
lattice_basis_t *lattice_basis_alloc(size_t n, size_t m);

/** Free a lattice basis */
void lattice_basis_free(lattice_basis_t *b);

/**
 * Compute Gram-Schmidt orthogonalization of the basis.
 *
 * Given basis B = [b₁,...,bₙ], compute orthogonal basis B* = [b₁*,...,bₙ*]:
 *   b₁* = b₁
 *   b_i* = b_i - ∑_{j=1}^{i-1} μ_{i,j} · b_j*
 * where μ_{i,j} = ⟨b_i, b_j*⟩ / ||b_j*||²
 *
 * Used in LLL reduction and Gaussian sampling over lattices.
 * Complexity: O(n²·m).
 *
 * @param basis     Input basis (modified in place to store B*)
 * @param mu        Output: μ coefficients (n×n matrix, only j<i used)
 * @param norms_sq  Output: squared norms ||b_i*||²
 * @return 0 on success
 */
int lattice_gram_schmidt(lattice_basis_t *basis, double **mu, double *norms_sq);

/**
 * Compute lattice determinant: det(Λ) = ∏_{i=1}^n ||b_i*||.
 *
 * For integer lattices, det(Λ)² = det(B^T B).
 * For q-ary lattices Λ_q^⊥(A) with random A (n ≪ m):
 *   det(Λ) ≈ q^n with overwhelming probability.
 *
 * Complexity: O(n²·m) via Gram-Schmidt.
 *
 * @return the lattice determinant (volume of fundamental parallelepiped)
 */
double lattice_determinant(const lattice_basis_t *basis);

/**
 * Hadamard ratio: measures basis quality.
 * H(B) = (det(Λ) / ∏||b_i||)^(1/n)
 *
 * H(B) ∈ (0, 1]. Value close to 1 means nearly orthogonal basis.
 * Low value means poor basis quality (needs reduction).
 *
 * Complexity: O(n·m).
 */
double lattice_hadamard_ratio(const lattice_basis_t *basis);

/**
 * Initialize a modular lattice Λ_q^⊥(A) from matrix A.
 *
 * @param n  Number of rows (security parameter, typically 128-256)
 * @param m  Number of columns (m > n·log q, typically 512-4096)
 * @param q  Modulus (typically a prime, 2^12 to 2^32)
 * @return initialized modular lattice
 */
modular_lattice_t *modular_lattice_alloc(size_t n, size_t m, int64_t q);

/** Free a modular lattice */
void modular_lattice_free(modular_lattice_t *L);

/**
 * Matrix-vector multiplication y = A·x (mod q).
 *
 * For A ∈ ℤ_q^(n×m), x ∈ ℤ^m:
 *   y_i = ∑_{j=0}^{m-1} A[i][j] · x[j] (mod q)
 *
 * This is the core operation in SIS verification and hash evaluation.
 * Complexity: O(n·m).
 *
 * @param L   Modular lattice (provides A, n, m, q)
 * @param x   Input vector of dimension m
 * @param y   Output vector of dimension n (result in [0, q-1])
 * @return 0 on success
 */
int modular_lattice_mv_mult(const modular_lattice_t *L,
                            const lattice_vector_t *x,
                            lattice_vector_t *y);

/**
 * Generate a random matrix A ∈ ℤ_q^(n×m) using a cryptographically
 * suitable pseudorandom generator seeded from /dev/urandom.
 *
 * For efficiency in practice, A is often generated from a short seed
 * using an extendable-output function (XOF), e.g., SHAKE-128.
 *
 * Complexity: O(n·m).
 */
int modular_lattice_random_A(modular_lattice_t *L);

/**
 * Compute the expected shortest vector length in Λ_q^⊥(A) using the
 * Gaussian heuristic:
 *   λ₁(Λ) ≈ √(m/(2πe)) · q^(n/m) · √(det Λ)^(1/m)
 *
 * This provides a baseline for setting SIS norm bound β.
 * Complexity: O(1).
 */
double lattice_gaussian_heuristic_lambda1(const modular_lattice_t *L);

/**
 * Check if a vector x ∈ ℤ^m is in Λ_q^⊥(A):
 *   1. Verify A·x ≡ 0 (mod q)
 *   2. Verify ||x|| ≤ β (if β > 0)
 *
 * @param L  Modular lattice
 * @param x  Candidate vector
 * @return true if x is a valid SIS solution
 */
bool lattice_check_membership(const modular_lattice_t *L,
                              const lattice_vector_t *x);

/**
 * Generate a random q-ary lattice with given parameters.
 * This constructs A uniformly random in ℤ_q^(n×m).
 *
 * @param n    Security parameter (rows)
 * @param m    Sample complexity (columns, m ≫ n)
 * @param q    Modulus
 * @param beta Norm bound for SIS solutions
 * @return initialized modular lattice
 */
modular_lattice_t *lattice_generate_random(size_t n, size_t m,
                                            int64_t q, int64_t beta);

/* ============================================================================
 * L4: Fundamental Lattice Theorems (stated in C for verification)
 * ============================================================================
 *
 * Minkowski's Theorem (geometric form):
 *   Any centrally symmetric convex body S ⊂ ℝ^n with vol(S) > 2^n·det(Λ)
 *   contains a non-zero lattice point.
 *
 * Minkowski's First Theorem (corollary):
 *   λ₁(Λ) ≤ √n · det(Λ)^(1/n)
 *
 * These theorems bound the length of the shortest vector and justify
 * why SIS solutions exist when m is sufficiently large.
 */

/**
 * Minkowski upper bound on λ₁:
 *   λ₁ ≤ √n · det(Λ)^(1/n)
 *
 * Complexity: O(1).
 */
double lattice_minkowski_bound(const lattice_basis_t *basis);

/**
 * Check Minkowski's theorem condition for a given search radius r:
 *   If r > √n · det(Λ)^(1/n), then a non-zero lattice vector of
 *   length ≤ r is guaranteed to exist.
 *
 * @return true if a short vector must exist by Minkowski
 */
bool lattice_minkowski_guarantee(const lattice_basis_t *basis, double r);

/**
 * Babai's Nearest Plane algorithm for CVP (approximate).
 *
 * Given a lattice basis B and target t, compute lattice point v ≈ CVP(t):
 *   v = ∑_{i=1}^n ⌊⟨t - ∑_{j=i+1}^n c_j·b_j, b_i*⟩ / ||b_i*||²⌉ · b_i
 *
 * This is used inside the GPV Gaussian sampler (as subroutine of Klein's algorithm).
 * Complexity: O(n²·m).
 *
 * @return 0 on success
 */
int lattice_babai_nearest_plane(const lattice_basis_t *basis,
                                 const lattice_vector_t *target,
                                 lattice_vector_t *result,
                                 const double *norms_sq,
                                 const double **mu);

#endif /* LATTICE_H */

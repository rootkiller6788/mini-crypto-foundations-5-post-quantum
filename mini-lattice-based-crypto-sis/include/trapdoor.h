/**
 * trapdoor.h — Lattice Trapdoors for SIS-based Cryptography
 *
 * A lattice trapdoor is a short basis that enables efficient sampling
 * of short vectors satisfying A·x ≡ u (mod q). This is the central
 * cryptographic primitive enabling: digital signatures, identity-based
 * encryption, attribute-based encryption, and more from lattices.
 *
 * References:
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): "Trapdoors for hard
 *     lattices and new cryptographic constructions"
 *   - Micciancio & Peikert (EUROCRYPT 2012): "Trapdoors for lattices:
 *     simpler, tighter, faster, smaller" (MP12)
 *   - Ajtai (ICALP 1999): "Generating hard instances of the short basis problem"
 *
 * Knowledge Coverage:
 *   L1: Trapdoor definition, public matrix A, secret trapdoor R
 *   L2: One-wayness, preimage sampleability, collision resistance
 *   L3: G-trapdoor structure, gadget matrix G, tag H
 *   L5: Trapdoor generation (MP12), preimage sampling (GaussSamp)
 *   L8: G-trapdoors, efficient implementations
 */

#ifndef TRAPDOOR_H
#define TRAPDOOR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "lattice.h"
#include "sis.h"
#include "gaussian.h"

/* ============================================================================
 * L1: Trapdoor Definition
 * ============================================================================
 *
 * A trapdoor for matrix A ∈ ℤ_q^(n×m) is a short basis T for Λ_q^⊥(A).
 * Having T enables:
 *   1. Gaussian sampling: sample x ~ D_{Λ_q^⊥(A), s} efficiently
 *   2. Preimage sampling: given u, sample short x with A·x ≡ u (mod q)
 *
 * Public:  A ∈ ℤ_q^(n×m)  (looks uniformly random)
 * Secret:  T ∈ ℤ^(m×m)    (short basis for Λ_q^⊥(A))
 *
 * Trapdoor quality is measured by the Gram-Schmidt norm ||T̃||:
 * smaller ||T̃|| → better sampling quality → smaller Gaussian parameter s.
 *
 * Security: Without T, finding short vectors in Λ_q^⊥(A) is SIS-hard.
 */

/**
 * Trapdoor for a modular lattice.
 *
 * The trapdoor is a short basis T ∈ ℤ^(m×m) such that:
 *   - A·T ≡ 0 (mod q)  (T spans Λ_q^⊥(A))
 *   - ||T̃|| is small (Gram-Schmidt max norm)
 */
typedef struct {
    lattice_basis_t *T;         /**< short basis for Λ_q^⊥(A) (dimension m×m) */
    double           max_gs_norm; /**< max ||t_i*|| over Gram-Schmidt vectors */
    double           quality;     /**< basis quality: Hadamard ratio */
    bool             is_g_trapdoor; /**< true if MP12-style G-trapdoor */
} lattice_trapdoor_t;

/**
 * Public key for a trapdoor scheme.
 * A ∈ ℤ_q^(n×m) is the public verification/evaluation matrix.
 */
typedef struct {
    modular_lattice_t *lattice; /**< Λ_q^⊥(A) */
    lattice_trapdoor_t *trapdoor; /**< corresponding secret trapdoor (NULL for public) */
    size_t              n;       /**< rows */
    size_t              m;       /**< columns (m = n + w where w is trapdoor width) */
    int64_t             q;       /**< modulus */
    double              s;       /**< Gaussian parameter for sampling */
} trapdoor_public_key_t;

/* ============================================================================
 * L3: Gadget Matrix G
 * ============================================================================
 *
 * The "gadget" matrix G ∈ ℤ_q^(n×w) plays a key role in MP12 trapdoors:
 *   G = I_n ⊗ g^T   where g^T = [1, 2, 4, ..., 2^{k-1}]
 *   w = n·k          where k = ⌈log₂ q⌉
 *
 * Properties:
 *   - G has a simple, public short basis S: G·S ≡ 0 (mod q)
 *   - Given any u, can efficiently sample short x with G·x = u
 *   - dim = n × n·⌈log₂ q⌉
 *
 * The gadget enables the tag-based trapdoor construction:
 *   A = [Ā | G - Ā·R] where R is the trapdoor
 */

/**
 * Gadget vector g^T = [1, 2, 4, ..., 2^{k-1}] ∈ ℤ_q^{1×k}
 * where k = ⌈log₂ q⌉.
 */
typedef struct {
    int64_t *g;       /**< gadget vector entries [1, 2, 4, ..., 2^{k-1}] */
    size_t   k;       /**< number of entries = ⌈log₂ q⌉ */
    int64_t  q;       /**< modulus */
} gadget_vector_t;

/**
 * Gadget matrix G = I_n ⊗ g^T ∈ ℤ_q^(n × n·k).
 */
typedef struct {
    int64_t    **G;    /**< gadget matrix (n × n·k) */
    size_t       n;    /**< number of rows */
    size_t       w;    /**< number of columns = n·k */
    int64_t      q;    /**< modulus */
    gadget_vector_t gvec; /**< underlying gadget vector */
} gadget_matrix_t;

/**
 * Initialize gadget vector for modulus q.
 * g = [1, 2, 4, ..., 2^{k-1}] where k = ⌈log₂ q⌉.
 *
 * Complexity: O(k).
 */
gadget_vector_t gadget_vector_init(int64_t q);

/**
 * Initialize the full gadget matrix G = I_n ⊗ g^T.
 * Complexity: O(n·k).
 *
 * @param n  Lattice dimension parameter
 * @param q  Modulus
 * @return initialized gadget matrix
 */
gadget_matrix_t *gadget_matrix_alloc(size_t n, int64_t q);

/** Free gadget matrix */
void gadget_matrix_free(gadget_matrix_t *G);

/**
 * Efficiently sample a short preimage for the gadget matrix:
 * given u ∈ ℤ_q^n, find short x ∈ ℤ^w such that G·x ≡ u (mod q).
 *
 * This uses the bit-decomposition property of g:
 * For each i, the i-th block of x is the binary decomposition of u_i.
 *
 * Complexity: O(n·k) = O(n·log q).
 *
 * @return sampled short vector x
 */
lattice_vector_t *gadget_sample_preimage(const gadget_matrix_t *G,
                                          const lattice_vector_t *u);

/* ============================================================================
 * L5: Trapdoor Generation Algorithms
 * ============================================================================
 */

/**
 * Generate a trapdoor using the Micciancio-Peikert (MP12) method.
 *
 * Algorithm (MP12, simplified):
 *   1. Generate uniform Ā ∈ ℤ_q^(n×n̄) where n̄ = m - w
 *   2. Sample trapdoor R from discrete Gaussian D_{ℤ^(n̄×w), s}
 *   3. Compute A = [Ā | G - Ā·R] ∈ ℤ_q^(n×m)
 *   4. Output: public A, secret R
 *
 * The trapdoor R allows efficient Gaussian sampling over Λ_q^⊥(A)
 * via the self-reduction to the gadget lattice.
 *
 * Parameters:
 *   - n:  security parameter (e.g., 256)
 *   - n̄ = m - w:  randomness width (e.g., n)
 *   - w = n·⌈log₂ q⌉:  gadget width
 *   - m = n̄ + w:  total columns
 *   - q:  modulus
 *
 * Complexity: O(n·m·log q).
 *
 * @param n       Security parameter
 * @param q       Modulus
 * @param s       Gaussian width for trapdoor sampling
 * @param pk      Output: public key with A
 * @param trap    Output: trapdoor R
 * @return 0 on success
 */
int trapdoor_generate_mp12(size_t n, int64_t q, double s,
                            trapdoor_public_key_t *pk,
                            lattice_trapdoor_t *trap);

/**
 * Generate a simpler GPV-style trapdoor (Ajtai's construction).
 *
 * Algorithm:
 *   1. Generate random short basis T ∈ ℤ^(m×m)
 *   2. Generate random B ∈ ℤ_q^(n×m-n)
 *   3. Compute A' ∈ ℤ_q^(n×n) from the last n columns of T
 *   4. If A' not invertible, retry
 *   5. Output A = [B | A'] and T
 *
 * This is simpler conceptually but MP12 is more efficient in practice.
 *
 * Complexity: O(m²·n).
 *
 * @return 0 on success
 */
int trapdoor_generate_ajtai(size_t n, size_t m, int64_t q, double s,
                             trapdoor_public_key_t *pk,
                             lattice_trapdoor_t *trap);

/** Free trapdoor */
void trapdoor_free(lattice_trapdoor_t *trap);

/** Free public key */
void trapdoor_public_key_free(trapdoor_public_key_t *pk);

/* ============================================================================
 * L5: Preimage Sampling (GaussSamp)
 * ============================================================================
 *
 * Given a trapdoor for A, sample a short preimage x such that:
 *   A·x ≡ u (mod q),   x ~ D_{Λ_q^u(A), s}
 */

/**
 * Gaussian preimage sampling: SampleGaussian(A, T, s, u).
 *
 * GPV algorithm (using trapdoor T as short basis):
 *   1. Run randomized nearest-plane (Klein's algorithm) on lattice
 *      coset Λ_q^u(A) with Gaussian parameter s
 *   2. Output x ~ D_{Λ_q^u(A), s, 0}
 *
 * For MP12 trapdoors (G-trapdoor), uses the more efficient
 * perturbation method: sample p from a perturbation distribution,
 * then use gadget inversion.
 *
 * Complexity:
 *   - GPV with full basis: O(m²·m) = O(m³)
 *   - MP12 perturbation: O(n·m·log q)
 *
 * @param pk      Public key with A
 * @param trap    Secret trapdoor
 * @param u       Target syndrome ∈ ℤ_q^n
 * @param s       Gaussian width parameter
 * @param sol     Output: sampled preimage x
 * @return 0 on success
 */
int trapdoor_gaussian_preimage(const trapdoor_public_key_t *pk,
                                const lattice_trapdoor_t *trap,
                                const lattice_vector_t *u,
                                double s,
                                sis_solution_t *sol);

/**
 * Sample from the discrete Gaussian over the lattice Λ_q^⊥(A)
 * (zero syndrome, i.e., sample a short lattice vector).
 *
 * Equivalent to trapdoor_gaussian_preimage with u = 0.
 *
 * @return 0 on success
 */
int trapdoor_sample_lattice_vector(const trapdoor_public_key_t *pk,
                                    const lattice_trapdoor_t *trap,
                                    double s,
                                    sis_solution_t *sol);

/**
 * Perturbation sampling for MP12 trapdoors.
 *
 * Sample a perturbation vector p from a carefully chosen Gaussian
 * such that the covariance of the final output is correct.
 *
 * This is the key trick making MP12 efficient: the perturbation
 * covariance is Σ = s²·I - σ²·[R|I]^T[R|I], where σ² depends on
 * the gadget Gaussian width.
 *
 * Complexity: O(n̄·w) = O(n²·log q).
 *
 * @return 0 on success
 */
int trapdoor_perturbation_sample(const trapdoor_public_key_t *pk,
                                  const lattice_trapdoor_t *trap,
                                  double s,
                                  lattice_vector_t *p);

/**
 * Verify trapdoor correctness:
 *   1. Check A·T ≡ 0 (mod q)
 *   2. Check ||T̃|| is "short" (below threshold)
 *   3. Check that spans full rank
 *
 * @return true if trapdoor is valid for A
 */
bool trapdoor_verify(const trapdoor_public_key_t *pk,
                     const lattice_trapdoor_t *trap);

/**
 * Estimate the quality of a trapdoor: max ||t_i*||.
 * Smaller is better.
 *
 * @return maximum Gram-Schmidt norm
 */
double trapdoor_quality(const lattice_trapdoor_t *trap);

#endif /* TRAPDOOR_H */

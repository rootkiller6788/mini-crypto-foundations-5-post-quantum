/**
 * gaussian.h — Discrete Gaussian Sampling over Lattices
 *
 * Discrete Gaussian distributions are central to lattice-based cryptography.
 * They provide the "smoothing" needed for worst-case to average-case reductions,
 * trapdoor sampling (GPV), and signature schemes.
 *
 * References:
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): "Trapdoors for hard
 *     lattices and new cryptographic constructions" — GPV sampling framework
 *   - Klein (2000) / GPV (2008): Randomized nearest-plane algorithm
 *   - Micciancio & Regev (2007): Gaussian measures on lattices
 *   - Peikert (2010): "An efficient and parallel Gaussian sampler for lattices"
 *
 * Knowledge Coverage:
 *   L1: Continuous Gaussian, discrete Gaussian over ℤ, over lattices
 *   L2: Smoothing parameter, tail bounds, statistical distance
 *   L3: Gaussian measure on ℝ^n, covariance, spectral norm
 *   L5: Rejection sampling, Klein/GPV sampler, Peikert's convolution sampler
 */

#ifndef GAUSSIAN_H
#define GAUSSIAN_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "lattice.h"

/* ============================================================================
 * L1: Gaussian Distribution Definitions
 * ============================================================================
 *
 * Continuous Gaussian on ℝ^n with center c and parameter s:
 *   ρ_{s,c}(x) = exp(-π·||x-c||² / s²)
 *
 * Discrete Gaussian on lattice Λ with center c and parameter s:
 *   D_{Λ,s,c}(x) = ρ_{s,c}(x) / ρ_{s,c}(Λ)
 *   where ρ_{s,c}(Λ) = ∑_{y∈Λ} ρ_{s,c}(y)
 *
 * For ℤ^n (integer lattice), sampling D_{ℤ^n,s,c} means:
 *   Pr[x] ∝ exp(-π·||x-c||² / s²)
 *
 * Properties:
 *   - Tail bound: Pr[||x|| > s·√n] ≤ 2^{-n} (negligible)
 *   - Smoothing parameter η_ε(Λ): smallest s such that ρ_{1/s}(Λ*\{0}) ≤ ε
 */

/**
 * Gaussian parameter configuration.
 *
 * Key relationships (L1-L2):
 *   - σ = s/√(2π): standard deviation
 *   - s > η_ε(Λ): parameter exceeds smoothing → distribution is "smooth"
 *   - s ≫ ||B*||·√(log n): needed for trapdoor Gaussian sampling
 */
typedef struct {
    double s;          /**< Gaussian parameter (width / standard deviation factor) */
    double sigma;      /**< standard deviation σ = s/√(2π) */
    double center;     /**< center of Gaussian (for 1D sampling) */
    double tail_bound; /**< tailcut bound: sample range = [-τ·σ, τ·σ] */
    double tau;        /**< tailcut parameter (typically τ ≈ 12-13 for 2^{-100}) */
} gaussian_params_t;

/**
 * A discrete Gaussian sample vector over ℤ^m.
 */
typedef struct {
    lattice_vector_t *x;   /**< sampled vector x ∈ ℤ^m */
    double            prob; /**< probability ∝ ρ_{s,c}(x) */
} gaussian_sample_t;

/* ============================================================================
 * L2: Smoothing Parameter
 * ============================================================================
 *
 * The smoothing parameter η_ε(Λ) quantifies when the discrete Gaussian
 * becomes "smooth" — i.e., the Gaussian mass is roughly uniformly
 * distributed over cosets of the lattice.
 *
 * Theorem (Micciancio-Regev 2007):
 *   For s ≥ η_ε(Λ), the statistical distance between D_{Λ,s,c} mod (Λ')
 *   and the uniform distribution over Λ/Λ' is at most 2ε.
 */

/**
 * Estimate the smoothing parameter η_ε(Λ) for a lattice.
 *
 * For a lattice with basis B and dual basis length ||B̃||:
 *   η_ε(Λ) ≤ ||B̃|| · √(log(2n(1+1/ε))/π)
 *
 * A looser but simpler bound:
 *   η_ε(Λ) ≤ λ_n(Λ) · √(log(2n(1+1/ε))/π)
 *
 * Complexity: O(n·m) for dual basis computation.
 *
 * @return estimated smoothing parameter s ≥ η_ε
 */
double gaussian_smoothing_parameter(const lattice_basis_t *basis, double epsilon);

/**
 * Check if Gaussian parameter s exceeds the smoothing parameter.
 * When s ≥ η_ε, the discrete Gaussian behaves "nicely" (uniform on cosets).
 *
 * @return true if s ≥ η_ε(Λ)
 */
bool gaussian_is_smoothing(const lattice_basis_t *basis,
                            double s, double epsilon);

/**
 * Compute the smoothing parameter lower bound for q-ary lattices.
 *
 * For Λ = Λ_q^⊥(A):
 *   η_ε(Λ) ≤ √(ln(2m(1+1/ε))/π) · (some function of A)
 *
 * Complexity: O(1) approximation.
 */
double gaussian_smoothing_qary(const modular_lattice_t *L, double epsilon);

/* ============================================================================
 * L5: Discrete Gaussian Sampling Algorithms
 * ============================================================================
 */

/**
 * Initialize Gaussian parameters with reasonable defaults.
 *
 * @param s     Gaussian width parameter
 * @param tau   Tailcut parameter (e.g., 12.0)
 * @return initialized parameters
 */
gaussian_params_t gaussian_params_init(double s, double tau);

/**
 * Sample from 1-dimensional discrete Gaussian D_{ℤ,s,c}.
 *
 * Uses rejection sampling with a uniform proposal distribution:
 *   1. Sample integer x uniformly from [⌊c-τ·s⌋, ⌈c+τ·s⌉]
 *   2. Accept with probability ρ_{s,c}(x) / ρ_{s,c}(0)
 *      = exp(-π·(x-c)²/s²)
 *
 * This is the building block for higher-dimensional sampling.
 * Complexity: O(τ·s) expected, constant tailcut factor.
 *
 * @param p    Gaussian parameters
 * @return sampled integer from D_{ℤ,s,c}
 */
int64_t gaussian_sample_1d(const gaussian_params_t *p);

/**
 * Sample from m-dimensional discrete Gaussian D_{ℤ^m,s,c} over integer lattice.
 *
 * Uses coordinate-wise independent sampling:
 *   For each coordinate i ∈ [0, m-1]:
 *     x_i ~ D_{ℤ,s,c_i}
 *
 * This is valid because D_{ℤ^m} = ⊗ D_{ℤ} (product distribution).
 *
 * Complexity: O(m·τ·s).
 *
 * @param p     Gaussian parameters (s, tau)
 * @param dim   Dimension m
 * @param c     Center vector (or NULL for zero-centered)
 * @return sampled vector (caller frees via gaussian_sample_free)
 */
gaussian_sample_t *gaussian_sample_zm(const gaussian_params_t *p,
                                       size_t dim,
                                       const lattice_vector_t *c);

/**
 * Free a Gaussian sample.
 */
void gaussian_sample_free(gaussian_sample_t *s);

/**
 * Klein's / GPV randomized nearest-plane algorithm.
 *
 * Sample from discrete Gaussian D_{Λ,s,c} over an arbitrary lattice Λ
 * given a (possibly short) basis B.
 *
 * Algorithm (GPV 2008, Section 4.2):
 *   1. v ← 0
 *   2. c' ← c
 *   3. For i = n down to 1:
 *      a. c'_i ← ⟨c', b_i*⟩ / ||b_i*||²
 *      b. z_i ← SampleZ(c'_i, s/||b_i*||)  // 1D Gaussian
 *      c. c' ← c' - z_i·b_i
 *      d. v ← v + z_i·b_i
 *   4. Return v
 *
 * This produces D_{Λ,s,c}-distributed output when s ≥ ||B*||·ω(√log n).
 * The output is statistically close to the target distribution.
 *
 * Complexity: O(n²·m) (dominated by Gram-Schmidt preprocessing).
 *
 * @param basis     Lattice basis (GS-preprocessed)
 * @param gs_mu     Gram-Schmidt μ coefficients
 * @param gs_norms  Gram-Schmidt ||b_i*||²
 * @param p         Gaussian parameters
 * @param center    Center vector c (NULL for 0)
 * @return sampled lattice vector (distributed as D_{Λ,s,c})
 */
gaussian_sample_t *gaussian_sample_lattice(const lattice_basis_t *basis,
                                            const double **gs_mu,
                                            const double *gs_norms,
                                            const gaussian_params_t *p,
                                            const lattice_vector_t *center);

/**
 * Peikert's convolution sampling approach.
 *
 * For lattices admitting a convolution structure (e.g., q-ary lattices
 * with gadget trapdoors), sample as:
 *   x = x₁ + G·x₂
 * where x₁ ~ D_{Λ₁,s} and x₂ ~ D_{ℤ^w,t} for appropriate parameters.
 *
 * This enables constant-time sampling (no Gram-Schmidt needed).
 *
 * @param L    Modular lattice Λ_q^⊥(A)
 * @param p    Gaussian parameters
 * @param use_convolution  If true, use Peikert method if applicable
 * @return sampled short vector
 */
gaussian_sample_t *gaussian_sample_convolution(const modular_lattice_t *L,
                                                const gaussian_params_t *p,
                                                bool use_convolution);

/**
 * Compute the statistical distance between two discrete Gaussian
 * distributions over ℤ with different parameters.
 *
 * Statistical distance: Δ(P, Q) = (1/2)·∑_x |P(x)-Q(x)|
 *
 * This bounds the distinguishing advantage of any adversary.
 *
 * @return statistical distance in [0, 1]
 */
double gaussian_statistical_distance(double s1, double c1,
                                      double s2, double c2,
                                      double epsilon);

/**
 * Tailcut probability: probability that |x| > τ·s for x ~ D_{ℤ,s}.
 *
 * Bound: Pr[|x| > τ·s] ≤ 2·exp(-π·τ²)
 *
 * For τ=12: bound ≈ 2·exp(-π·144) ≈ 2^{-651} (utterly negligible).
 */
double gaussian_tail_bound(double tau);

#endif /* GAUSSIAN_H */

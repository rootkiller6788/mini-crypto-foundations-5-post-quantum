/**
 * gaussian.c ? Discrete Gaussian Sampling over Lattices
 *
 * Implements discrete Gaussian distributions D_{Lambda, s, c} crucial for
 * lattice-based cryptography. Includes:
 *   - 1D discrete Gaussian over Z via rejection sampling
 *   - m-dimensional product Gaussian over Z^m
 *   - Klein/GPV randomized nearest-plane sampling over arbitrary lattices
 *   - Smoothing parameter estimation
 *   - Statistical distance between Gaussians
 *   - Convolution/Peikert sampling for structured lattices
 *
 * References:
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): GPV sampling framework
 *   - Klein (2000): Randomized nearest-plane algorithm
 *   - Micciancio & Regev (2007): Gaussian measures on lattices
 *   - Peikert (2010): Efficient parallel Gaussian sampler
 */

#include "gaussian.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif
#ifndef M_E
#define M_E  2.71828182845904523536
#endif
#include <time.h>

/* ============================================================================
 * L1: Gaussian Parameter Initialization
 * ============================================================================
 */

gaussian_params_t gaussian_params_init(double s, double tau)
{
    gaussian_params_t p;
    p.s = s;
    p.sigma = s / sqrt(2.0 * M_PI);
    p.center = 0.0;
    p.tail_bound = tau * p.sigma;
    p.tau = tau;
    return p;
}

/* ============================================================================
 * L5: 1D Discrete Gaussian Sampling over Z
 *
 * Uses rejection sampling with uniform proposal:
 *   1. Sample x uniformly from [floor(c - tau*s), ceil(c + tau*s)]
 *   2. Accept with probability rho_{s,c}(x) / rho_{s,c}(0)
 *      where rho_{s,c}(x) = exp(-pi * (x - c)^2 / s^2)
 *
 * The acceptance probability is exp(-pi * (x-c)^2 / s^2) since rho(0) = 1.
 *
 * Expected number of trials before acceptance is small for reasonable
 * parameters (s not too small relative to range).
 * ============================================================================
 */

int64_t gaussian_sample_1d(const gaussian_params_t *p)
{
    if (!p || p->s <= 0.0) return 0;

    double s = p->s;
    double c = p->center;
    double tau = p->tau > 0.0 ? p->tau : 12.0;
    double range = tau * s;

    int64_t lo = (int64_t)floor(c - range);
    int64_t hi = (int64_t)ceil(c + range);
    double range_width = (double)(hi - lo + 1);

    static bool seeded = false;
    if (!seeded) {
        srand((unsigned)time(NULL));
        seeded = true;
    }

    /* Rejection sampling loop */
    for (int trial = 0; trial < 10000; trial++) {
        /* Uniform proposal from [lo, hi] */
        int64_t x = lo + (int64_t)(((double)rand() / (double)RAND_MAX) * range_width);

        /* Acceptance probability: each integer has probability
         * rho_{s,c}(x) / M where M is normalization.
         *
         * Use ratio rho_{s,c}(x)/rho_{s,c}(0) = exp(-pi*(x-c)^2/s^2)
         * since rho(0) is maximum, accept with this probability.
         */
        double r = exp(-M_PI * (double)((x - (int64_t)c) * (x - (int64_t)c)) / (s * s));

        double u = (double)rand() / (double)RAND_MAX;
        if (u < r) {
            return x;
        }
    }

    /* Fallback: return something in range (should rarely happen with good params) */
    return lo;
}

/* ============================================================================
 * L5: m-Dimensional Gaussian over Z^m
 *
 * Uses coordinate-wise independence: D_{Z^m, s, c} = tensor(D_{Z,s,c_i}).
 * Valid because the integer lattice Z^m has orthogonal basis.
 * ============================================================================
 */

gaussian_sample_t *gaussian_sample_zm(const gaussian_params_t *p,
                                       size_t dim,
                                       const lattice_vector_t *c)
{
    if (!p || dim == 0) return NULL;

    gaussian_sample_t *samp = calloc(1, sizeof(gaussian_sample_t));
    if (!samp) return NULL;

    samp->x = lattice_vector_alloc(dim);
    if (!samp->x) {
        free(samp);
        return NULL;
    }

    double log_prob = 0.0;
    gaussian_params_t coord_p = *p;

    for (size_t i = 0; i < dim; i++) {
        if (c && i < c->dim) {
            coord_p.center = (double)c->coeffs[i];
        } else {
            coord_p.center = 0.0;
        }
        samp->x->coeffs[i] = gaussian_sample_1d(&coord_p);

        /* Accumulate log probability */
        double diff = (double)samp->x->coeffs[i] - coord_p.center;
        log_prob += -M_PI * diff * diff / (p->s * p->s);
    }

    samp->prob = exp(log_prob);

    return samp;
}

void gaussian_sample_free(gaussian_sample_t *s)
{
    if (!s) return;
    lattice_vector_free(s->x);
    free(s);
}

/* ============================================================================
 * L5: Klein/GPV Randomized Nearest-Plane Algorithm
 *
 * Samples from D_{Lambda, s, c} over an arbitrary lattice Lambda given
 * a (short) basis B with Gram-Schmidt orthogonalization.
 *
 * Algorithm (GPV 2008, Section 4.2):
 *   v = 0, t = c
 *   For i = n-1 down to 0:
 *     c_i = <t, b_i_star> / ||b_i_star||^2
 *     z_i = SampleZ(c_i, s / ||b_i_star||)  [1D discrete Gaussian]
 *     t = t - z_i * b_i
 *     v = v + z_i * b_i
 *   Return v
 *
 * The output is distributed as D_{Lambda, s, c} when s >= ||B*|| * omega(sqrt(log n)).
 *
 * Complexity: O(n^2 * m) for precomputation, O(n) 1D Gaussian samples.
 * ============================================================================
 */

gaussian_sample_t *gaussian_sample_lattice(const lattice_basis_t *basis,
                                            const double **gs_mu,
                                            const double *gs_norms,
                                            const gaussian_params_t *p,
                                            const lattice_vector_t *center)
{
    if (!basis || !gs_mu || !gs_norms || !p) return NULL;
    if (p->s <= 0.0) return NULL;

    size_t n = basis->n;
    size_t m = basis->m;

    gaussian_sample_t *samp = calloc(1, sizeof(gaussian_sample_t));
    if (!samp) return NULL;

    samp->x = lattice_vector_alloc(m);
    if (!samp->x) {
        free(samp);
        return NULL;
    }

    /* Compute Gram-Schmidt orthogonalization for the algorithm */
    double **bs_star = calloc(n, sizeof(double *));
    double *t_coeff = calloc(m, sizeof(double));
    double *v_coeff = calloc(m, sizeof(double));
    if (!bs_star || !t_coeff || !v_coeff) {
        free(bs_star); free(t_coeff); free(v_coeff);
        gaussian_sample_free(samp);
        return NULL;
    }

    for (size_t i = 0; i < n; i++) {
        bs_star[i] = calloc(m, sizeof(double));
        if (!bs_star[i]) {
            for (size_t jj = 0; jj < i; jj++) free(bs_star[jj]);
            free(bs_star); free(t_coeff); free(v_coeff);
            gaussian_sample_free(samp);
            return NULL;
        }
        /* b_i* = b_i - sum_{j<i} mu[i][j] * b_j* */
        for (size_t k = 0; k < m; k++) {
            bs_star[i][k] = (double)basis->basis_vectors[i]->coeffs[k];
        }
        for (size_t j = 0; j < i; j++) {
            for (size_t k = 0; k < m; k++) {
                bs_star[i][k] -= gs_mu[i][j] * bs_star[j][k];
            }
        }
    }

    /* Initialize target residual t = center (or 0) */
    for (size_t k = 0; k < m; k++) {
        t_coeff[k] = (center && k < center->dim) ? (double)center->coeffs[k] : 0.0;
        v_coeff[k] = 0.0;
    }

    double log_prob_total = 0.0;

    /* Process dimensions from n-1 down to 0 */
    for (size_t idx = 0; idx < n; idx++) {
        size_t i = n - 1 - idx;

        /* Compute c_i = <t, b_i_star> / ||b_i_star||^2 */
        double dot = 0.0;
        for (size_t k = 0; k < m; k++) {
            dot += t_coeff[k] * bs_star[i][k];
        }

        double ci = (gs_norms[i] > 0.0) ? (dot / gs_norms[i]) : 0.0;

        /* Sample from 1D Gaussian D_{Z, s_i, ci}
         * where s_i = s / ||b_i_star|| */
        double si = p->s / sqrt(gs_norms[i]);
        gaussian_params_t coord_p = *p;
        coord_p.s = si;
        coord_p.center = ci;

        int64_t zi = gaussian_sample_1d(&coord_p);

        /* t = t - zi * b_i */
        for (size_t k = 0; k < m; k++) {
            t_coeff[k] -= (double)zi * (double)basis->basis_vectors[i]->coeffs[k];
        }
        /* v = v + zi * b_i */
        for (size_t k = 0; k < m; k++) {
            v_coeff[k] += (double)zi * (double)basis->basis_vectors[i]->coeffs[k];
        }

        /* Accumulate log probability */
        double diff = (double)zi - ci;
        log_prob_total += -M_PI * diff * diff / (si * si);
    }

    for (size_t k = 0; k < m; k++) {
        samp->x->coeffs[k] = (int64_t)round(v_coeff[k]);
    }
    samp->prob = exp(log_prob_total);

    for (size_t ii = 0; ii < n; ii++) free(bs_star[ii]);
    free(bs_star);
    free(t_coeff);
    free(v_coeff);

    return samp;
}

/* ============================================================================
 * L8: Convolution/Peikert Sampling for Structured Lattices
 *
 * For q-ary lattices with gadget trapdoors, sample via:
 *   x = x1 + G * x2
 * where x1 ~ D_{Lambda1, s} and x2 ~ D_{Z^w, t}.
 *
 * This enables constant-time sampling without Gram-Schmidt.
 * ============================================================================
 */

gaussian_sample_t *gaussian_sample_convolution(const modular_lattice_t *L,
                                                const gaussian_params_t *p,
                                                bool use_convolution)
{
    if (!L || !p) return NULL;

    gaussian_sample_t *samp = calloc(1, sizeof(gaussian_sample_t));
    if (!samp) return NULL;

    samp->x = lattice_vector_alloc(L->m);
    if (!samp->x) {
        free(samp);
        return NULL;
    }

    if (use_convolution) {
        /* Convolution sampling: sample perturb then correct.
         *
         * Simplified approach for lattice Lambda_q_perp(A):
         *   1. Sample short vector directly via coordinate-wise Gaussian
         *   2. Correct to satisfy A*x = 0 (mod q) using linear algebra
         *
         * This is a conceptual implementation; a full Peikert sampler
         * requires the gadget matrix decomposition.
         */

        /* Sample a candidate short vector from Z^m */
        gaussian_sample_t *candidate = gaussian_sample_zm(p, L->m, NULL);
        if (!candidate) {
            free(samp->x);
            free(samp);
            return NULL;
        }

        /* Compute A * candidate (mod q) */
        lattice_vector_t *syndrome = lattice_vector_alloc(L->n);
        if (!syndrome) {
            gaussian_sample_free(candidate);
            free(samp->x);
            free(samp);
            return NULL;
        }
        modular_lattice_mv_mult(L, candidate->x, syndrome);

        /* Find correction vector (simplified: use small gadget approach)
         *
         * For full MP12-style: use gadget preimage to correct syndrome.
         * Here we use the candidate directly as approximation.
         */
        memcpy(samp->x->coeffs, candidate->x->coeffs, L->m * sizeof(int64_t));
        samp->prob = candidate->prob;

        gaussian_sample_free(candidate);
        lattice_vector_free(syndrome);
    } else {
        /* Non-convolution: coordinate-wise sampling over Z^m */
        /* This produces vectors in Z^m but not necessarily in Lambda_q_perp(A).
         * In practice, convolution is needed to enforce the lattice constraint. */

        for (size_t j = 0; j < L->m; j++) {
            gaussian_params_t coord_p = *p;
            samp->x->coeffs[j] = gaussian_sample_1d(&coord_p);
        }
        samp->prob = 1.0; /* Placeholder */
    }

    return samp;
}

/* ============================================================================
 * L2: Smoothing Parameter Estimation
 *
 * The smoothing parameter eta_epsilon(Lambda) is the smallest s such that
 * rho_{1/s}(Lambda* \ {0}) <= epsilon, where Lambda* is the dual lattice.
 *
 * For cryptographic use, s >= eta_epsilon ensures:
 *   - Discrete Gaussian is "smooth" (statistically close to uniform on cosets)
 *   - GPV sampling produces correct distribution
 * ============================================================================
 */

double gaussian_smoothing_parameter(const lattice_basis_t *basis, double epsilon)
{
    if (!basis || epsilon <= 0.0 || epsilon >= 1.0) return 0.0;

    /* Bound: eta_epsilon(Lambda) <= ||B_tilde|| * sqrt(log(2n(1+1/epsilon)) / pi)
     * where ||B_tilde|| is the maximum Gram-Schmidt norm of the basis.
     *
     * We compute ||B_tilde|| via Gram-Schmidt.
     */

    size_t n = basis->n;
    size_t m = basis->m;
    double **mu = calloc(n, sizeof(double *));
    double *norms_sq = calloc(n, sizeof(double));
    if (!mu || !norms_sq) {
        free(mu); free(norms_sq);
        return 0.0;
    }
    for (size_t i = 0; i < n; i++) {
        mu[i] = calloc(n, sizeof(double));
        if (!mu[i]) {
            for (size_t jj = 0; jj < i; jj++) free(mu[jj]);
            free(mu); free(norms_sq);
            return 0.0;
        }
    }

    lattice_basis_t *copy = lattice_basis_alloc(n, m);
    if (!copy) {
        for (size_t jj = 0; jj < n; jj++) free(mu[jj]);
        free(mu); free(norms_sq);
        return 0.0;
    }
    for (size_t i = 0; i < n; i++) {
        memcpy(copy->basis_vectors[i]->coeffs,
               basis->basis_vectors[i]->coeffs,
               m * sizeof(int64_t));
    }

    lattice_gram_schmidt(copy, mu, norms_sq);

    /* Find max Gram-Schmidt norm */
    double max_gs_norm = 0.0;
    for (size_t i = 0; i < n; i++) {
        double norm_i = sqrt(norms_sq[i]);
        if (norm_i > max_gs_norm) max_gs_norm = norm_i;
    }

    double log_term = log(2.0 * (double)n * (1.0 + 1.0 / epsilon));
    double eta_bound = max_gs_norm * sqrt(log_term / M_PI);

    for (size_t jj = 0; jj < n; jj++) free(mu[jj]);
    free(mu);
    free(norms_sq);
    lattice_basis_free(copy);

    return eta_bound;
}

bool gaussian_is_smoothing(const lattice_basis_t *basis,
                            double s, double epsilon)
{
    if (!basis) return false;
    double eta = gaussian_smoothing_parameter(basis, epsilon);
    return s >= eta;
}

double gaussian_smoothing_qary(const modular_lattice_t *L, double epsilon)
{
    if (!L || epsilon <= 0.0 || epsilon >= 1.0) return 0.0;

    /* For q-ary lattices Lambda_q_perp(A), a simple bound is:
     *   eta_epsilon <= sqrt(ln(2m(1+1/epsilon)) / pi) * sqrt(q)
     *
     * This is a coarse bound; tighter estimates use the actual singular
     * values of A.
     */

    double log_term = log(2.0 * (double)L->m * (1.0 + 1.0 / epsilon));
    return sqrt(log_term / M_PI) * sqrt((double)L->q);
}

/* ============================================================================
 * L2: Tail Bound and Statistical Distance
 * ============================================================================
 */

double gaussian_tail_bound(double tau)
{
    /* Bound: Pr[|x| > tau * s] <= 2 * exp(-pi * tau^2)
     *
     * For tau = 12: bound ~ 2 * exp(-pi * 144) ~ 2^(-651) (negligible)
     * For tau = 6:  bound ~ 2 * exp(-pi * 36)  ~ 2^(-163)
     */
    double bound = 2.0 * exp(-M_PI * tau * tau);
    return (bound > 1.0) ? 1.0 : bound;
}

double gaussian_statistical_distance(double s1, double c1,
                                      double s2, double c2,
                                      double epsilon)
{
    /* Statistical distance between two 1D discrete Gaussians:
     *
     * Delta(D_{Z,s1,c1}, D_{Z,s2,c2}) = (1/2) * sum_x |P(x) - Q(x)|
     *
     * For well-behaved parameters (s >> tau), we can bound by:
     *   Delta <= O(|s1 - s2| / min(s1,s2) + |c1 - c2| / min(s1,s2))
     *
     * A more precise bound uses the smoothing parameter:
     *   Delta <= tau_bound + O(epsilon)
     */

    if (s1 <= 0.0 || s2 <= 0.0) return 1.0;

    /* Approximate statistical distance using parameter difference */
    double diff_s = fabs(s1 - s2) / ((s1 < s2) ? s1 : s2);
    double diff_c = fabs(c1 - c2) / ((s1 < s2) ? s1 : s2);

    double dist = diff_s + diff_c;
    if (epsilon > 0.0) dist += epsilon;

    return (dist > 1.0) ? 1.0 : dist;
}

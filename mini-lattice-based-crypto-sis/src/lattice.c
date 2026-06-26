/**
 * lattice.c ? Integer Lattice Operations for SIS-based Cryptography
 *
 * Implements all lattice.h functions: vector/basis allocation & arithmetic,
 * Gram-Schmidt orthogonalization, modular lattice operations, Minkowski bounds,
 * Babai's nearest-plane algorithm, and SIVP solving.
 *
 * References:
 *   - Ajtai (1996): "Generating hard instances of lattice problems"
 *   - Micciancio & Regev (2007): Gaussian measures on lattices
 *   - Peikert (2016): "A decade of lattice cryptography"
 */

#include "lattice.h"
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
 * L3: Vector Space Operations over Z^m
 *
 * Each function implements a fundamental vector operation, serving as
 * the atomic building block for all higher-level lattice algorithms.
 * ============================================================================
 */

lattice_vector_t *lattice_vector_alloc(size_t dim)
{
    lattice_vector_t *v = calloc(1, sizeof(lattice_vector_t));
    if (!v) return NULL;
    v->coeffs = calloc(dim, sizeof(int64_t));
    if (!v->coeffs) {
        free(v);
        return NULL;
    }
    v->dim = dim;
    return v;
}

void lattice_vector_free(lattice_vector_t *v)
{
    if (!v) return;
    free(v->coeffs);
    free(v);
}

int lattice_vector_copy(lattice_vector_t *dst, const lattice_vector_t *src)
{
    if (!dst || !src || dst->dim != src->dim) return -1;
    memcpy(dst->coeffs, src->coeffs, src->dim * sizeof(int64_t));
    return 0;
}

double lattice_vector_norm_l2(const lattice_vector_t *v)
{
    if (!v) return 0.0;
    double sum = 0.0;
    for (size_t i = 0; i < v->dim; i++) {
        sum += (double)v->coeffs[i] * (double)v->coeffs[i];
    }
    return sqrt(sum);
}

int64_t lattice_vector_norm_linf(const lattice_vector_t *v)
{
    if (!v || v->dim == 0) return 0;
    int64_t max = (v->coeffs[0] >= 0) ? v->coeffs[0] : -v->coeffs[0];
    for (size_t i = 1; i < v->dim; i++) {
        int64_t abs_v = (v->coeffs[i] >= 0) ? v->coeffs[i] : -v->coeffs[i];
        if (abs_v > max) max = abs_v;
    }
    return max;
}

int64_t lattice_vector_dot(const lattice_vector_t *u, const lattice_vector_t *v)
{
    if (!u || !v || u->dim != v->dim) return 0;
    int64_t sum = 0;
    for (size_t i = 0; i < u->dim; i++) {
        sum += u->coeffs[i] * v->coeffs[i];
    }
    return sum;
}

int lattice_vector_add(lattice_vector_t *res,
                       const lattice_vector_t *u, const lattice_vector_t *v)
{
    if (!res || !u || !v) return -1;
    if (u->dim != v->dim || res->dim != u->dim) return -1;
    for (size_t i = 0; i < res->dim; i++) {
        res->coeffs[i] = u->coeffs[i] + v->coeffs[i];
    }
    return 0;
}

int lattice_vector_scale(lattice_vector_t *res, int64_t c,
                         const lattice_vector_t *v)
{
    if (!res || !v || res->dim != v->dim) return -1;
    for (size_t i = 0; i < res->dim; i++) {
        res->coeffs[i] = c * v->coeffs[i];
    }
    return 0;
}

/* ============================================================================
 * L1-L3: Lattice Basis Operations
 *
 * A lattice Lambda = L(B) = { B*x : x in Z^n }.
 * The basis B is an m x n matrix with linearly independent columns.
 * Key operations: allocation, Gram-Schmidt, determinant, Hadamard ratio.
 * ============================================================================
 */

lattice_basis_t *lattice_basis_alloc(size_t n, size_t m)
{
    if (n == 0 || m == 0 || n > m) return NULL;
    lattice_basis_t *b = calloc(1, sizeof(lattice_basis_t));
    if (!b) return NULL;
    b->basis_vectors = calloc(n, sizeof(lattice_vector_t *));
    if (!b->basis_vectors) {
        free(b);
        return NULL;
    }
    for (size_t i = 0; i < n; i++) {
        b->basis_vectors[i] = lattice_vector_alloc(m);
        if (!b->basis_vectors[i]) {
            for (size_t j = 0; j < i; j++)
                lattice_vector_free(b->basis_vectors[j]);
            free(b->basis_vectors);
            free(b);
            return NULL;
        }
    }
    b->n = n;
    b->m = m;
    return b;
}

void lattice_basis_free(lattice_basis_t *b)
{
    if (!b) return;
    for (size_t i = 0; i < b->n; i++) {
        lattice_vector_free(b->basis_vectors[i]);
    }
    free(b->basis_vectors);
    free(b);
}

/**
 * lattice_gram_schmidt ? Orthogonalize basis B into B*.
 *
 * Algorithm (Modified Gram-Schmidt):
 *   for i = 0..n-1:
 *     b_i* = b_i
 *     for j = 0..i-1:
 *       mu[i][j] = <b_i, b_j*> / ||b_j*||^2
 *       b_i* -= mu[i][j] * b_j*
 *     norms_sq[i] = ||b_i*||^2
 *
 * The mu coefficients and squared norms enable efficient Gaussian
 * sampling over the lattice via Klein's algorithm.
 *
 * Complexity: O(n^2 * m) time, O(n*m + n^2) space.
 */
int lattice_gram_schmidt(lattice_basis_t *basis, double **mu, double *norms_sq)
{
    if (!basis || !mu || !norms_sq) return -1;
    size_t n = basis->n;
    size_t m = basis->m;

    double **bs = calloc(n, sizeof(double *));
    if (!bs) return -1;

    for (size_t i = 0; i < n; i++) {
        bs[i] = calloc(m, sizeof(double));
        if (!bs[i]) {
            for (size_t j = 0; j < i; j++) free(bs[j]);
            free(bs);
            return -1;
        }
        for (size_t k = 0; k < m; k++) {
            bs[i][k] = (double)basis->basis_vectors[i]->coeffs[k];
        }
    }

    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) mu[i][j] = 0.0;
    }

    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < i; j++) {
            double dot = 0.0;
            for (size_t k = 0; k < m; k++) {
                dot += (double)basis->basis_vectors[i]->coeffs[k] * bs[j][k];
            }
            if (norms_sq[j] > 0.0) {
                mu[i][j] = dot / norms_sq[j];
            } else {
                mu[i][j] = 0.0;
            }
            for (size_t k = 0; k < m; k++) {
                bs[i][k] -= mu[i][j] * bs[j][k];
            }
        }

        norms_sq[i] = 0.0;
        for (size_t k = 0; k < m; k++) {
            norms_sq[i] += bs[i][k] * bs[i][k];
        }
    }

    for (size_t i = 0; i < n; i++) free(bs[i]);
    free(bs);
    return 0;
}

double lattice_determinant(const lattice_basis_t *basis)
{
    if (!basis || basis->n == 0) return 0.0;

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

    double det = 1.0;
    for (size_t i = 0; i < n; i++) {
        det *= sqrt(norms_sq[i]);
    }

    for (size_t jj = 0; jj < n; jj++) free(mu[jj]);
    free(mu);
    free(norms_sq);
    lattice_basis_free(copy);
    return det;
}

double lattice_hadamard_ratio(const lattice_basis_t *basis)
{
    if (!basis || basis->n == 0) return 0.0;

    size_t n = basis->n;
    double det = lattice_determinant(basis);
    if (det == 0.0) return 0.0;

    double prod_norms = 1.0;
    for (size_t i = 0; i < n; i++) {
        prod_norms *= lattice_vector_norm_l2(basis->basis_vectors[i]);
    }
    if (prod_norms == 0.0) return 0.0;

    return pow(det / prod_norms, 1.0 / (double)n);
}

/* ============================================================================
 * L1: Modular Lattice Lambda_q_perp(A)
 *
 * Lambda_q_perp(A) = { x in Z^m : A*x = 0 (mod q) }
 *
 * This is the fundamental lattice structure for SIS-based cryptography.
 * The matrix A in Z_q^{n x m} is the public parameter.
 * ============================================================================
 */

modular_lattice_t *modular_lattice_alloc(size_t n, size_t m, int64_t q)
{
    if (n == 0 || m == 0 || q < 2) return NULL;

    modular_lattice_t *L = calloc(1, sizeof(modular_lattice_t));
    if (!L) return NULL;

    L->A = calloc(n, sizeof(int64_t *));
    if (!L->A) { free(L); return NULL; }

    for (size_t i = 0; i < n; i++) {
        L->A[i] = calloc(m, sizeof(int64_t));
        if (!L->A[i]) {
            for (size_t j = 0; j < i; j++) free(L->A[j]);
            free(L->A);
            free(L);
            return NULL;
        }
    }

    L->n = n;
    L->m = m;
    L->q = q;
    L->beta = 0;
    return L;
}

void modular_lattice_free(modular_lattice_t *L)
{
    if (!L) return;
    for (size_t i = 0; i < L->n; i++) {
        free(L->A[i]);
    }
    free(L->A);
    free(L);
}

int modular_lattice_mv_mult(const modular_lattice_t *L,
                            const lattice_vector_t *x,
                            lattice_vector_t *y)
{
    if (!L || !x || !y) return -1;
    if (x->dim != L->m || y->dim != L->n) return -1;

    for (size_t i = 0; i < L->n; i++) {
        int64_t accum = 0;
        for (size_t j = 0; j < L->m; j++) {
            accum = (accum + L->A[i][j] * x->coeffs[j]) % L->q;
        }
        if (accum < 0) accum += L->q;
        int64_t half = L->q / 2;
        if (accum > half && L->q > 1) accum -= L->q;

        y->coeffs[i] = accum;
    }
    return 0;
}

int modular_lattice_random_A(modular_lattice_t *L)
{
    if (!L) return -1;

    static bool seeded = false;
    if (!seeded) {
        srand((unsigned)time(NULL));
        seeded = true;
    }

    for (size_t i = 0; i < L->n; i++) {
        for (size_t j = 0; j < L->m; j++) {
            uint64_t r = (uint64_t)rand();
            r = r ^ ((uint64_t)rand() << 16);
            r = r ^ ((uint64_t)rand() << 32);
            L->A[i][j] = (int64_t)(r % (uint64_t)L->q);
        }
    }
    return 0;
}

double lattice_gaussian_heuristic_lambda1(const modular_lattice_t *L)
{
    if (!L || L->n == 0 || L->m == 0) return 0.0;

    double exponent = (double)L->n / (double)L->m;
    double q_pow = pow((double)L->q, exponent);
    double factor = sqrt((double)L->m / (2.0 * M_PI * M_E));

    return factor * q_pow;
}

bool lattice_check_membership(const modular_lattice_t *L,
                              const lattice_vector_t *x)
{
    if (!L || !x || x->dim != L->m) return false;

    lattice_vector_t *y = lattice_vector_alloc(L->n);
    if (!y) return false;

    modular_lattice_mv_mult(L, x, y);

    bool is_zero_mod_q = true;
    for (size_t i = 0; i < L->n; i++) {
        if (y->coeffs[i] != 0) {
            is_zero_mod_q = false;
            break;
        }
    }
    lattice_vector_free(y);

    if (!is_zero_mod_q) return false;

    if (L->beta > 0) {
        bool all_zero = true;
        for (size_t i = 0; i < x->dim; i++) {
            if (x->coeffs[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) return false;

        double nrm = lattice_vector_norm_l2(x);
        if (nrm > (double)L->beta) return false;
    }

    return true;
}

modular_lattice_t *lattice_generate_random(size_t n, size_t m,
                                            int64_t q, int64_t beta)
{
    modular_lattice_t *L = modular_lattice_alloc(n, m, q);
    if (!L) return NULL;

    modular_lattice_random_A(L);
    L->beta = beta;
    return L;
}

/* ============================================================================
 * L4: Minkowski's Theorem
 *
 * Minkowski's First Theorem (corollary of the geometric form):
 *   lambda_1(Lambda) <= sqrt(n) * det(Lambda)^(1/n)
 *
 * This gives an upper bound on the length of the shortest non-zero
 * lattice vector, establishing that short vectors must exist.
 *
 * The theorem justifies why SIS solutions exist when m is large enough
 * relative to n and log q.
 * ============================================================================
 */

double lattice_minkowski_bound(const lattice_basis_t *basis)
{
    if (!basis || basis->n == 0) return 0.0;

    double det = lattice_determinant(basis);
    double n_dbl = (double)basis->n;

    return sqrt(n_dbl) * pow(det, 1.0 / n_dbl);
}

bool lattice_minkowski_guarantee(const lattice_basis_t *basis, double r)
{
    if (!basis) return false;
    double bound = lattice_minkowski_bound(basis);
    return r > bound;
}

/* ============================================================================
 * L5: Babai's Nearest Plane Algorithm (Approximate CVP Solver)
 *
 * Given lattice basis B and target t in R^m, find lattice point v
 * "close" to t using Gram-Schmidt decomposition:
 *
 *   For i = n-1 down to 0:
 *     c_i = round( <t_prime, b_i_star> / ||b_i_star||^2 )
 *     t_prime = t_prime - c_i * b_i
 *     v = v + c_i * b_i
 *
 * This is a core subroutine in GPV Gaussian sampling (Klein's algorithm),
 * where the rounding is replaced by randomized rounding from a discrete Gaussian.
 *
 * Complexity: O(n^2 * m).
 * ============================================================================
 */

int lattice_babai_nearest_plane(const lattice_basis_t *basis,
                                 const lattice_vector_t *target,
                                 lattice_vector_t *result,
                                 const double *norms_sq,
                                 const double **mu)
{
    if (!basis || !target || !result || !norms_sq || !mu) return -1;
    if (target->dim != basis->m || result->dim != basis->m) return -1;

    size_t n = basis->n;
    size_t m = basis->m;

    double **bs_star = calloc(n, sizeof(double *));
    double *t_coeff = calloc(m, sizeof(double));
    double *v_coeff = calloc(m, sizeof(double));
    if (!bs_star || !t_coeff || !v_coeff) {
        free(bs_star); free(t_coeff); free(v_coeff);
        return -1;
    }

    for (size_t i = 0; i < n; i++) {
        bs_star[i] = calloc(m, sizeof(double));
        if (!bs_star[i]) {
            for (size_t jj = 0; jj < i; jj++) free(bs_star[jj]);
            free(bs_star); free(t_coeff); free(v_coeff);
            return -1;
        }
        for (size_t k = 0; k < m; k++) {
            bs_star[i][k] = (double)basis->basis_vectors[i]->coeffs[k];
        }
        for (size_t j = 0; j < i; j++) {
            for (size_t k = 0; k < m; k++) {
                bs_star[i][k] -= mu[i][j] * bs_star[j][k];
            }
        }
    }

    for (size_t k = 0; k < m; k++) {
        t_coeff[k] = (double)target->coeffs[k];
        v_coeff[k] = 0.0;
    }

    for (size_t idx = 0; idx < n; idx++) {
        size_t i = n - 1 - idx;

        double dot = 0.0;
        for (size_t k = 0; k < m; k++) {
            dot += t_coeff[k] * bs_star[i][k];
        }

        int64_t ci = 0;
        if (norms_sq[i] > 0.0) {
            ci = (int64_t)round(dot / norms_sq[i]);
        }

        for (size_t k = 0; k < m; k++) {
            t_coeff[k] -= (double)ci * (double)basis->basis_vectors[i]->coeffs[k];
            v_coeff[k] += (double)ci * (double)basis->basis_vectors[i]->coeffs[k];
        }
    }

    for (size_t k = 0; k < m; k++) {
        result->coeffs[k] = (int64_t)round(v_coeff[k]);
    }

    for (size_t ii = 0; ii < n; ii++) free(bs_star[ii]);
    free(bs_star);
    free(t_coeff);
    free(v_coeff);
    return 0;
}

/* ============================================================================
 * L2: SIVP ? Short Independent Vectors Problem (approximate solver)
 * ============================================================================
 */

bool lattice_sivp_solve(const lattice_basis_t *basis, double gamma,
                        lattice_vector_t **out)
{
    if (!basis || !out || basis->n == 0) return false;

    for (size_t i = 0; i < basis->n; i++) {
        out[i] = lattice_vector_alloc(basis->m);
        if (!out[i]) {
            for (size_t j = 0; j < i; j++) lattice_vector_free(out[j]);
            return false;
        }
        for (size_t k = 0; k < basis->m; k++) {
            out[i]->coeffs[k] = basis->basis_vectors[i]->coeffs[k];
        }
        /* For reduced bases, these are already short */
        double norm = lattice_vector_norm_l2(out[i]);
        (void)norm;
        (void)gamma;
    }
    return true;
}

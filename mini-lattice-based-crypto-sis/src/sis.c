/**
 * sis.c ? Short Integer Solution (SIS) Problem Implementation
 *
 * Implements SIS/ISIS instance management, parameter selection/validation,
 * security estimation against known attacks, solution verification,
 * the Ajtai one-way/hash function, and collision finding.
 *
 * References:
 *   - Ajtai (STOC 1996): "Generating hard instances of lattice problems"
 *   - Micciancio & Regev (2007): Worst-case to average-case reductions
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): Trapdoors for hard lattices
 */

#include "sis.h"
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
 * L1-L2: SIS Parameter Validation and Security Estimation
 * ============================================================================
 */

bool sis_params_validate(const sis_params_t *p)
{
    if (!p) return false;

    /* 1. n must be at least 100 for meaningful security */
    if (p->n < 100) return false;

    /* 2. m must be larger than n (compression requirement) */
    if (p->m <= p->n) return false;

    /* 3. m > n * log2(q) ensures Ajtai function is compressing */
    double nlogq = (double)p->n * log2((double)p->q);
    if ((double)p->m <= nlogq) return false;

    /* 4. q > beta * sqrt(m) ensures solutions exist (pigeonhole) */
    if (p->q <= p->beta * sqrt((double)p->m)) return false;

    /* 5. beta >= 1 for non-trivial solution */
    if (p->beta < 1) return false;

    return true;
}

double sis_estimate_security_bits(const sis_params_t *p)
{
    if (!p) return 0.0;

    /* BKZ attack estimation (Alkim et al. 2016, core-SVP hardness):
     *
     * The BKZ algorithm with blocksize b has running time
     * approximated by 2^(0.292*b) in the sieving regime.
     *
     * For SIS, we need root-Hermite factor delta such that:
     *   beta / sqrt(m) = delta^m * q^(n/m)
     *
     * Then the required blocksize b satisfies:
     *   delta = ((pi*b)^(1/b) * b / (2*pi*e))^(1/(2*(b-1)))
     *
     * We solve numerically for b, then estimate cost as 2^(0.292*b).
     */

    double n_dbl = (double)p->n;
    double m_dbl = (double)p->m;
    double q_dbl = (double)p->q;
    double beta_dbl = (double)p->beta;

    /* Required root-Hermite factor delta */
    double log_delta_target = (log(beta_dbl / sqrt(m_dbl)) - (n_dbl / m_dbl) * log(q_dbl)) / m_dbl;

    /* Search for blocksize b that achieves this delta */
    int b_low = 2, b_high = 2000;
    double cost_bits = 0.0;

    for (int b = b_low; b <= b_high; b++) {
        double b_dbl = (double)b;
        /* root-Hermite factor for BKZ-b */
        double log_delta_b = log((M_PI * b_dbl) * pow(b_dbl, 1.0/b_dbl) / (2.0 * M_PI * M_E))
                             / (2.0 * (b_dbl - 1.0));

        if (log_delta_b <= log_delta_target) {
            /* Found sufficient blocksize */
            cost_bits = 0.292 * b_dbl;
            break;
        }
    }

    return cost_bits;
}

int sis_select_params(int target_bits, sis_params_t *p)
{
    if (!p || target_bits < 64) return -1;

    /* Heuristic parameter selection for target security level.
     *
     * Strategy:
     *   1. Choose n ~ target_bits (roughly)
     *   2. Choose q such that log2(q) ~ 2 * log2(n) for efficient operations
     *   3. Choose m > n * log2(q) for compression
     *   4. Choose beta to meet security target against BKZ
     */

    /* Conservative parameter selection */
    if (target_bits <= 128) {
        p->n = 256;
        p->q = (1LL << 16) - 1;  /* ~2^16, practical prime */
        p->m = p->n * 17;         /* n * ceil(log2(q)) + margin */
    } else if (target_bits <= 192) {
        p->n = 384;
        p->q = (1LL << 20) - 1;
        p->m = p->n * 21;
    } else {
        p->n = 512;
        p->q = (1LL << 24) - 1;
        p->m = p->n * 25;
    }

    /* beta = 2^15 = 32768 is a typical choice for 128-bit */
    p->beta = (int64_t)(1LL << (target_bits / 8));
    p->beta_l2 = (double)p->beta;

    return 0;
}

/* ============================================================================
 * L1: SIS/ISIS Instance Creation and Destruction
 * ============================================================================
 */

sis_instance_t *sis_instance_create(const sis_params_t *p)
{
    if (!p || !sis_params_validate(p)) return NULL;

    sis_instance_t *inst = calloc(1, sizeof(sis_instance_t));
    if (!inst) return NULL;

    inst->lattice = modular_lattice_alloc(p->n, p->m, p->q);
    if (!inst->lattice) {
        free(inst);
        return NULL;
    }
    modular_lattice_random_A(inst->lattice);
    inst->lattice->beta = p->beta;
    inst->params = *p;

    return inst;
}

isis_instance_t *isis_instance_create(const sis_params_t *p)
{
    if (!p || !sis_params_validate(p)) return NULL;

    isis_instance_t *inst = calloc(1, sizeof(isis_instance_t));
    if (!inst) return NULL;

    inst->lattice = modular_lattice_alloc(p->n, p->m, p->q);
    if (!inst->lattice) {
        free(inst);
        return NULL;
    }
    modular_lattice_random_A(inst->lattice);
    inst->lattice->beta = p->beta;
    inst->params = *p;

    /* Generate random target u in Z_q^n */
    inst->target = lattice_vector_alloc(p->n);
    if (!inst->target) {
        modular_lattice_free(inst->lattice);
        free(inst);
        return NULL;
    }
    for (size_t i = 0; i < p->n; i++) {
        inst->target->coeffs[i] = (int64_t)(rand() % p->q);
    }

    return inst;
}

isis_instance_t *isis_instance_create_with_target(const sis_params_t *p,
                                                    const lattice_vector_t *u)
{
    if (!p || !u || u->dim != p->n) return NULL;

    isis_instance_t *inst = calloc(1, sizeof(isis_instance_t));
    if (!inst) return NULL;

    inst->lattice = modular_lattice_alloc(p->n, p->m, p->q);
    if (!inst->lattice) {
        free(inst);
        return NULL;
    }
    modular_lattice_random_A(inst->lattice);
    inst->lattice->beta = p->beta;
    inst->params = *p;

    inst->target = lattice_vector_alloc(p->n);
    if (!inst->target) {
        modular_lattice_free(inst->lattice);
        free(inst);
        return NULL;
    }
    memcpy(inst->target->coeffs, u->coeffs, p->n * sizeof(int64_t));

    return inst;
}

void sis_instance_free(sis_instance_t *inst)
{
    if (!inst) return;
    modular_lattice_free(inst->lattice);
    free(inst);
}

void isis_instance_free(isis_instance_t *inst)
{
    if (!inst) return;
    modular_lattice_free(inst->lattice);
    lattice_vector_free(inst->target);
    free(inst);
}

void sis_solution_free(sis_solution_t *sol)
{
    if (!sol) return;
    lattice_vector_free(sol->x);
    free(sol);
}

/* ============================================================================
 * L5: SIS/ISIS Solution Verification
 * ============================================================================
 */

bool sis_verify_solution(const sis_instance_t *inst, const sis_solution_t *sol)
{
    if (!inst || !sol || !sol->x) return false;
    if (sol->x->dim != inst->lattice->m) return false;

    /* Check A*x = 0 (mod q) */
    lattice_vector_t *y = lattice_vector_alloc(inst->lattice->n);
    if (!y) return false;
    modular_lattice_mv_mult(inst->lattice, sol->x, y);
    bool ok = true;
    for (size_t i = 0; i < inst->lattice->n; i++) {
        if (y->coeffs[i] != 0) { ok = false; break; }
    }
    lattice_vector_free(y);
    if (!ok) return false;

    /* Check non-zero */
    bool is_zero = true;
    for (size_t i = 0; i < sol->x->dim; i++) {
        if (sol->x->coeffs[i] != 0) { is_zero = false; break; }
    }
    if (is_zero) return false;

    /* Check norm bound */
    double norm = lattice_vector_norm_l2(sol->x);
    if (inst->params.beta > 0 && norm > (double)inst->params.beta) return false;

    return true;
}

bool isis_verify_solution(const isis_instance_t *inst, const sis_solution_t *sol)
{
    if (!inst || !sol || !sol->x) return false;
    if (sol->x->dim != inst->lattice->m) return false;

    /* Check A*x = u (mod q) */
    lattice_vector_t *y = lattice_vector_alloc(inst->lattice->n);
    if (!y) return false;
    modular_lattice_mv_mult(inst->lattice, sol->x, y);
    bool ok = true;
    for (size_t i = 0; i < inst->lattice->n; i++) {
        if (y->coeffs[i] != inst->target->coeffs[i]) { ok = false; break; }
    }
    lattice_vector_free(y);
    if (!ok) return false;

    /* Check norm bound */
    double norm = lattice_vector_norm_l2(sol->x);
    if (inst->params.beta > 0 && norm > (double)inst->params.beta) return false;

    return true;
}

bool sis_check_norm_bound(const sis_params_t *p, const lattice_vector_t *x)
{
    if (!p || !x) return false;
    return lattice_vector_norm_l2(x) <= (double)p->beta;
}

/* ============================================================================
 * L4: Ajtai Worst-Case to Average-Case Reduction Analysis
 * ============================================================================
 */

bool sis_ajtai_reduction_applies(const sis_params_t *p)
{
    if (!p) return false;

    /* Ajtai's reduction requires q to be sufficiently large relative
     * to beta and n. The informal condition is:
     *   q >= beta * omega(sqrt(n log n))
     *
     * We check the concrete condition:
     *   q >= beta * sqrt(n * log(n))
     */
    double threshold = (double)p->beta * sqrt((double)p->n * log((double)p->n));
    bool applies = (double)p->q >= threshold;

    return applies;
}

double sis_ajtai_sivp_factor(const sis_params_t *p)
{
    if (!p) return 0.0;

    /* Via Ajtai's reduction, SIS hardness implies SIVP hardness
     * with approximation factor gamma = O(beta * sqrt(n)).
     *
     * Concrete estimate: gamma = beta * sqrt(n)
     */
    return (double)p->beta * sqrt((double)p->n);
}

/* ============================================================================
 * L5: SIS Expected Solution Count
 * ============================================================================
 */

double sis_expected_solution_count(const sis_params_t *p)
{
    if (!p) return 0.0;

    /* Expected number of short vectors in Lambda_q_perp(A):
     *
     * Among all vectors in Z^m with ||x|| <= beta, approximately
     * vol(B_m(beta)) are integers. Of these, roughly q^n satisfy
     * the congruence A*x = 0 (mod q).
     *
     * Expected count = vol(B_m(beta)) / q^n
     *
     * Volume of m-dimensional Euclidean ball of radius beta:
     *   vol(B_m(r)) = (pi^(m/2) * r^m) / Gamma(m/2 + 1)
     *
     * Using Stirling approximation for Gamma for large m:
     *   vol(B_m(r)) ~ (2*pi*e/m)^(m/2) * r^m / sqrt(pi*m)
     *
     * For integer coefficient vectors of norm bound beta:
     * the count is approximately vol / q^n.
     */

    double m_dbl = (double)p->m;
    double n_dbl = (double)p->n;
    double q_dbl = (double)p->q;
    double beta_dbl = (double)p->beta;

    /* Stirling approximation for ball volume */
    double log_vol = (m_dbl / 2.0) * log(2.0 * M_PI * M_E / m_dbl)
                     + m_dbl * log(beta_dbl)
                     - 0.5 * log(M_PI * m_dbl);

    double log_denom = n_dbl * log(q_dbl);

    double log_count = log_vol - log_denom;

    if (log_count > 700.0) return INFINITY; /* Too large to represent */
    if (log_count < -700.0) return 0.0;

    return exp(log_count);
}

/* ============================================================================
 * L5: Ajtai Function (SIS-based One-Way/Hash Function)
 * ============================================================================
 */

int sis_ajtai_hash(const modular_lattice_t *L,
                   const lattice_vector_t *x,
                   lattice_vector_t *y)
{
    if (!L || !x || !y) return -1;
    return modular_lattice_mv_mult(L, x, y);
}

int sis_find_collision_birthday(const modular_lattice_t *L,
                                 lattice_vector_t *x1,
                                 lattice_vector_t *x2)
{
    if (!L || !x1 || !x2) return -1;

    /* Birthday method for collision finding (demo only, small params):
     *
     * The birthday bound requires O(2^(n*log2(q)/2)) trials.
     * For n=6, q=7, this is ~2^14 ~ 16384 trials (feasible).
     *
     * We try random x in {0,1}^m and look for collisions via hashing.
     */

    #define BIRTHDAY_MAX_TRIALS 65536
    size_t m = L->m;
    size_t n = L->n;

    /* Use a simple hash table approach */
    lattice_vector_t *y = lattice_vector_alloc(n);
    if (!y) return 0;

    /* For demo: try pairs of vectors and check collisions */
    int collisions = 0;
    static bool initialized = false;
    if (!initialized) {
        srand((unsigned)time(NULL));
        initialized = true;
    }

    for (int trial = 0; trial < BIRTHDAY_MAX_TRIALS / 2 && collisions == 0; trial++) {
        /* Generate random short x1 */
        for (size_t j = 0; j < m; j++) {
            x1->coeffs[j] = (rand() % 3) - 1; /* {-1, 0, 1} */
        }
        modular_lattice_mv_mult(L, x1, y);

        /* Store y1 for comparison */
        int64_t *y1_copy = calloc(n, sizeof(int64_t));
        memcpy(y1_copy, y->coeffs, n * sizeof(int64_t));

        /* Generate random short x2 and check */
        for (int inner = 0; inner < BIRTHDAY_MAX_TRIALS / 2; inner++) {
            for (size_t j = 0; j < m; j++) {
                x2->coeffs[j] = (rand() % 3) - 1;
            }

            /* Check x1 != x2 */
            bool same = true;
            for (size_t j = 0; j < m; j++) {
                if (x1->coeffs[j] != x2->coeffs[j]) { same = false; break; }
            }
            if (same) continue;

            modular_lattice_mv_mult(L, x2, y);
            bool match = true;
            for (size_t i = 0; i < n; i++) {
                if (y->coeffs[i] != y1_copy[i]) { match = false; break; }
            }

            if (match) {
                collisions = 1;
                free(y1_copy);
                lattice_vector_free(y);
                return 1;
            }
        }
        free(y1_copy);
    }

    lattice_vector_free(y);
    return collisions;
}

/* ============================================================================
 * L6: Ring-SIS Analysis
 * ============================================================================
 */

bool sis_is_ring_suitable(size_t n, int64_t q)
{
    /* Ring-SIS requires:
     *   1. n must be a power of 2 (for x^n+1 cyclotomic)
     *   2. q == 1 (mod 2n) for NTT-friendly modulus (primitive 2n-th root exists)
     */
    if (n == 0 || q < 2) return false;

    /* Check power of 2 */
    if ((n & (n - 1)) != 0) return false;

    /* Check q == 1 (mod 2n) */
    if (q % (int64_t)(2 * n) != 1) return false;

    return true;
}

double sis_ring_storage_improvement(size_t n)
{
    /* Ring-SIS uses m ring elements instead of n*m scalars.
     * Storage improvement ratio = (n*m) / m = n.
     */
    if (n == 0) return 0.0;
    return (double)n;
}

/*
 * mq_problem.c — Multivariate Quadratic Problem Implementation
 *
 * Implements the MQ problem: search, decision, system construction,
 * verification, hardness estimation, and the 3SAT-to-MQ reduction.
 *
 * L1: MQ-Search and MQ-Decision problem definitions
 * L4: NP-completeness via 3SAT reduction
 * L5: Brute-force search algorithm
 * L8: Complexity estimation (Gröbner, XL)
 */

#include "mq_problem.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

/* ── MQ System Allocation (L1) ─────────────────────────────── */

mq_system_t* mq_system_alloc(size_t m, size_t n) {
    mq_system_t* sys = (mq_system_t*)malloc(sizeof(mq_system_t));
    if (!sys) return NULL;
    sys->equations = mq_map_alloc(m, n);
    sys->targets = (gf256*)calloc(m, sizeof(gf256));
    sys->m = m;
    sys->n = n;
    if (!sys->equations || !sys->targets) {
        mq_map_free(sys->equations);
        free(sys->targets);
        free(sys);
        return NULL;
    }
    return sys;
}

void mq_system_free(mq_system_t* sys) {
    if (!sys) return;
    mq_map_free(sys->equations);
    free(sys->targets);
    free(sys);
}

/* ── Brute-Force Search (L5) ──────────────────────────────── */

/* Enumerate all GF(256)^n — only feasible for tiny n (n ≤ 3 in practice).
 * For n=3: 256^3 = 16,777,216 evaluations.
 * For n=4: 256^4 ≈ 4.3 billion — too many for this implementation.
 * Returns 1 and sets solution if found. */
int mq_search_bruteforce(gf256* solution, const mq_system_t* sys) {
    if (!sys || !solution) return 0;
    size_t n = sys->n;
    /* Only attempt for n ≤ 3 */
    if (n > 3) return 0;

    gf256* x = (gf256*)calloc(n, sizeof(gf256));
    if (!x) return 0;

    /* Total combinations = 256^n */
    /* We use nested loops for n ≤ 3 */
    if (n == 1) {
        for (uint16_t i = 0; i < 256; i++) {
            x[0] = (gf256)i;
            if (mq_system_verify(sys, x)) {
                memcpy(solution, x, n * sizeof(gf256));
                free(x);
                return 1;
            }
        }
    } else if (n == 2) {
        for (uint16_t i = 0; i < 256; i++) {
            x[0] = (gf256)i;
            for (uint16_t j = 0; j < 256; j++) {
                x[1] = (gf256)j;
                if (mq_system_verify(sys, x)) {
                    memcpy(solution, x, n * sizeof(gf256));
                    free(x);
                    return 1;
                }
            }
        }
    } else if (n == 3) {
        for (uint16_t i = 0; i < 256; i++) {
            x[0] = (gf256)i;
            for (uint16_t j = 0; j < 256; j++) {
                x[1] = (gf256)j;
                for (uint16_t k = 0; k < 256; k++) {
                    x[2] = (gf256)k;
                    if (mq_system_verify(sys, x)) {
                        memcpy(solution, x, n * sizeof(gf256));
                        free(x);
                        return 1;
                    }
                }
            }
        }
    }
    free(x);
    return 0;
}

int mq_decision_bruteforce(const mq_system_t* sys) {
    if (!sys) return 0;
    /* For n ≤ 3, use brute force. For larger n, always return 1
     * since random systems over large fields are satisfiable with high prob. */
    if (sys->n <= 3) {
        gf256* dummy = (gf256*)malloc(sys->n * sizeof(gf256));
        int result = mq_search_bruteforce(dummy, sys);
        free(dummy);
        return result;
    }
    /* Overdetermined systems (m ≫ n) are likely unsatisfiable.
     * For m > 2n, answer NO with confidence ≈ 1 - q^{n-m}. */
    if (sys->m > 2 * sys->n) return 0;
    /* Otherwise, random system over GF(q) with m=n is satisfiable
     * with probability ≈ 1 - 1/q^m for large q. */
    return 1;
}

/* ── System Construction (L5) ──────────────────────────────── */

mq_system_t* mq_system_random(size_t m, size_t n) {
    mq_system_t* sys = mq_system_alloc(m, n);
    if (!sys) return NULL;
    mq_map_random(sys->equations);
    return sys;
}

mq_system_t* mq_system_with_solution(size_t m, size_t n,
                                      const gf256* x_solution) {
    mq_system_t* sys = mq_system_alloc(m, n);
    if (!sys) return NULL;
    /* Generate random polynomials, then compute targets from solution.
     * But we want system F where F(x) = 0, so generate random F first,
     * then adjust constant terms so F(x_solution) = 0. */
    mq_map_random(sys->equations);
    for (size_t i = 0; i < m; i++) {
        gf256 val = mq_poly_eval(sys->equations->polys[i], x_solution);
        /* Adjust constant term so polynomial evaluates to 0 at x_solution */
        sys->equations->polys[i]->constant ^= val;
        sys->targets[i] = 0;
    }
    return sys;
}

/* ── Verification (L5) ────────────────────────────────────── */

int mq_system_verify(const mq_system_t* sys, const gf256* x) {
    if (!sys || !x) return 0;
    for (size_t i = 0; i < sys->m; i++) {
        gf256 val = mq_poly_eval(sys->equations->polys[i], x);
        if (val != sys->targets[i]) return 0;
    }
    return 1;
}

void mq_system_residual(gf256* residual, const mq_system_t* sys, const gf256* x) {
    if (!residual || !sys || !x) return;
    for (size_t i = 0; i < sys->m; i++) {
        gf256 val = mq_poly_eval(sys->equations->polys[i], x);
        residual[i] = val ^ sys->targets[i];
    }
}

/* ── Hardness Measures (L4, L8) ────────────────────────────── */

double mq_system_density(const mq_system_t* sys) {
    if (!sys) return 0.0;
    size_t n = sys->n;
    if (n == 0) return 0.0;
    size_t q_size_total = sys->m * (n * (n + 1)) / 2;
    if (q_size_total == 0) return 0.0;
    size_t nonzero = 0;
    for (size_t k = 0; k < sys->m; k++) {
        size_t q_size = (n * (n + 1)) / 2;
        for (size_t t = 0; t < q_size; t++) {
            if (sys->equations->polys[k]->quadratic[t] != 0) nonzero++;
        }
    }
    return (double)nonzero / (double)q_size_total;
}

double mq_system_overdetermination(const mq_system_t* sys) {
    if (!sys || sys->n == 0) return 0.0;
    return (double)sys->m / (double)sys->n;
}

double mq_estimate_grobner_complexity(const mq_system_t* sys) {
    /* Bardet et al. (2003, 2010): complexity of F4/F5 on random MQ system.
     * d_reg = degree of regularity ≈ min{d: coeff of (1-t^2)^m / (1-t)^n
     *                                    for t^d has negative coefficient}
     * For large q, d_reg ≈ n/(m-n) + 2 for m > n
     * complexity = O((n + d_reg choose d_reg)^ω) where ω ≈ 2.81
     * log2 complexity ≈ ω * d_reg * log2(n) for large n
     *
     * Using simplified formula from Bardet-Faugère-Salvy (2004):
     * d_reg = floor(m/n * something) for random over large fields
     */
    if (!sys) return 0.0;
    size_t n = sys->n, m = sys->m;
    if (m <= n) {
        /* Underdetermined: use hybrid approach estimate */
        return (double)n * 8.0 * log2(256.0); /* ≈ 64*n */
    }
    /* For m > n, d_reg ≈ n/(m-n) + 2 */
    double d_reg = (double)n / (double)(m - n) + 2.0;
    /* Complexity ~ binomial(n, d_reg)^ω, approximate as n^{ω * d_reg} */
    double log2_complexity = 2.81 * d_reg * log2((double)n);
    return log2_complexity;
}

double mq_estimate_xl_complexity(const mq_system_t* sys) {
    /* XL complexity: O((n + D choose D)^ω) where D ≈ ε * n
     * For overdetermined systems (m = ε n^2), D ≈ const.
     * For m = n: D ≈ n (exponential).
     * Simplified estimate: log2 ≈ ω * D * log2(n) */
    if (!sys) return 0.0;
    size_t n = sys->n, m = sys->m;
    /* Degree bound D for XL: need enough equations to eliminate.
     * Rough: D ≈ ceil(n * (m/n)^(-1/2)) */
    double ratio = (n > 0) ? (double)m / (double)n : 1.0;
    double D = (ratio > 2.0) ? ceil((double)n / sqrt(ratio)) : (double)n;
    double log2_complexity = 2.81 * D * log2((double)n);
    return (log2_complexity > 0) ? log2_complexity : 8.0 * (double)n;
}

/* ── 3SAT → MQ Reduction (L4: Cook-Levin in MQ context) ──── */

/* Encode each clause as a quadratic equation over GF(2):
 *   Clause: (ℓ₁ ∨ ℓ₂ ∨ ℓ₃)
 *   Variables: x₁, ..., x_n (boolean, x_i² = x_i over GF(2))
 *
 *   (ℓ₁ ∨ ℓ₂ ∨ ℓ₃) ⇔ (1+ℓ₁)(1+ℓ₂)(1+ℓ₃) = 0
 *   = 1 + ℓ₁ + ℓ₂ + ℓ₃ + ℓ₁ℓ₂ + ℓ₁ℓ₃ + ℓ₂ℓ₃ + ℓ₁ℓ₂ℓ₃ = 0
 *
 *   To make it quadratic: introduce auxiliary variable y_{ij} = x_i x_j
 *   Then ℓ₁ℓ₂ℓ₃ = x_i * x_j * x_k (up to negation) → cubic.
 *   We need to handle the cubic term. Use standard trick:
 *   Add auxiliary variable z and constraints.
 *
 *   Alternative: 3SAT polynomial encoding (Kipnis-Patarin 1999):
 *   (1-ℓ₁)(1-ℓ₂)(1-ℓ₃) = 0 over GF(2) ⇔ clause satisfied.
 *   Expand: (1+ℓ₁)(1+ℓ₂)(1+ℓ₃) = 0
 *   = 1 + ℓ₁ + ℓ₂ + ℓ₃ + ℓ₁ℓ₂ + ℓ₁ℓ₃ + ℓ₂ℓ₃ + ℓ₁ℓ₂ℓ₃ = 0
 *
 *   To eliminate cubic term ℓ₁ℓ₂ℓ₃:
 *   Introduce auxiliary variable w, add constraint w = ℓ₁ℓ₂ (quadratic).
 *   Then the cubic term becomes w*ℓ₃ which is still cubic?
 *   No, w*ℓ₃ = w * x_k or w * (1+x_k) which is quadratic.
 *
 *   So: for each clause j, we introduce one auxiliary var w_j,
 *   add equation: w_j + ℓ₁ℓ₂ = 0 (quadratic),
 *   and the clause eq: 1 + ℓ₁ + ℓ₂ + ℓ₃ + ℓ₁ℓ₂ + ℓ₁ℓ₃ + ℓ₂ℓ₃ + w_jℓ₃ = 0 (quadratic)
 *
 *   Each ℓ is either x_i or 1+x_i (negated).
 *   Total variables: n (original) + c (auxiliary) where c = num_clauses.
 *   Total equations: 2c (one aux, one clause).
 *   Over GF(2) ⊂ GF(256) naturally.
 */
mq_system_t* mq_from_3sat(const sat3_instance_t* sat) {
    if (!sat || sat->num_vars <= 0 || sat->num_clauses <= 0) return NULL;

    int n_orig = sat->num_vars;
    int n_aux = sat->num_clauses;  /* one auxiliary variable per clause */
    size_t n_total = (size_t)(n_orig + n_aux);
    size_t m_total = (size_t)(2 * sat->num_clauses);

    mq_system_t* sys = mq_system_alloc(m_total, n_total);
    if (!sys) return NULL;

    /* Helper: get literal value as expression.
     * ℓ = x_i if positive, 1+x_i if negative.
     * Returns: (is_negated, var_idx) */
    #define CLAUSE_VAR(c, k) (sat->clause_vars[(c) * 3 + (k)])

    for (int c = 0; c < sat->num_clauses; c++) {
        int v1 = CLAUSE_VAR(c, 0);
        int v2 = CLAUSE_VAR(c, 1);
        int v3 = CLAUSE_VAR(c, 2);

        /* Parse: positive var → idx; negative var → idx with flag */
        int neg1 = (v1 < 0); size_t x1 = (size_t)(neg1 ? -v1 - 1 : v1 - 1);
        int neg2 = (v2 < 0); size_t x2 = (size_t)(neg2 ? -v2 - 1 : v2 - 1);
        int neg3 = (v3 < 0); size_t x3 = (size_t)(neg3 ? -v3 - 1 : v3 - 1);

        /* Auxiliary variable index: n_orig + c */
        size_t w = (size_t)n_orig + (size_t)c;

        /* Equation for auxiliary variable: w + ℓ₁ℓ₂ = 0 (over GF(2))
         * ℓ₁ℓ₂ = (x_i + neg1)*(x_j + neg2) = x_i x_j + neg1*x_j + neg2*x_i + neg1*neg2
         * In GF(2): w + x_i*x_j + neg1*x_j + neg2*x_i + neg1*neg2 = 0 */
        {
            mq_poly_t* eq = sys->equations->polys[(size_t)(2 * c)];
            /* Set quadratic term x_i * x_j */
            mq_poly_set_quadratic(eq, x1, x2, 1);
            /* Set linear terms */
            if (neg2) mq_poly_set_linear(eq, x1, 1);  /* neg2*x_i */
            if (neg1) mq_poly_set_linear(eq, x2, 1);  /* neg1*x_j */
            /* Set auxiliary variable linear term */
            mq_poly_set_linear(eq, w, 1);  /* w (coefficient 1) */
            /* Constant: neg1*neg2 */
            if (neg1 && neg2) mq_poly_set_constant(eq, 1);
        }

        /* Clause equation: 1 + ℓ₁ + ℓ₂ + ℓ₃ + ℓ₁ℓ₂ + ℓ₁ℓ₃ + ℓ₂ℓ₃ + w*ℓ₃ = 0
         *
         * Rewrite each ℓ_a as (x_a + neg_a).
         * ℓₐℓ_b = x_a x_b + neg_b·x_a + neg_a·x_b + neg_a·neg_b
         * w·ℓ₃ = w·x₃ + neg₃·w
         *
         * Full expansion (linear in w, quadratic in others):
         * Constant: 1 + neg₁ + neg₂ + neg₃ + neg₁neg₂ + neg₁neg₃ + neg₂neg₃
         * Linear w: 1 (from w·x₃) + neg₃*w already accounted
         * Linear x: from singles + from pairwise + cancellation in GF(2)
         *
         * In GF(2): sum over GF(2), each coefficient is 0 or 1. */
        {
            mq_poly_t* eq = sys->equations->polys[(size_t)(2 * c + 1)];

            /* Quadratic terms: x1*x2, x1*x3, x2*x3, w*x3 */
            mq_poly_set_quadratic(eq, x1, x2, 1);
            mq_poly_set_quadratic(eq, x1, x3, 1);
            mq_poly_set_quadratic(eq, x2, x3, 1);
            mq_poly_set_quadratic(eq, (w < x3) ? w : x3, (w < x3) ? x3 : w, 1); /* w*x3 */

            /* Linear terms from ℓ₁ (coefficient in sum):
             * ℓ₁ contributes: 1 (from ℓ₁) + neg₂ (from ℓ₁ℓ₂) + neg₃ (from ℓ₁ℓ₃)
             * Actually from each pair ℓ₁ℓ_b: adds neg_b·x₁ */
            mq_poly_set_linear(eq, x1, (neg2 ^ neg3) ? 1 : 0);
            /* ℓ₂ contributes: 1 (from ℓ₂) + neg₁ + neg₃ */
            mq_poly_set_linear(eq, x2, (neg1 ^ neg3) ? 1 : 0);
            /* ℓ₃ contributes: 1 (from ℓ₃) + neg₁ (from ℓ₁ℓ₃) + neg₂ (from ℓ₂ℓ₃) + w */
            mq_poly_set_linear(eq, x3, (neg1 ^ neg2 ^ 1) ? 1 : 0);
            /* w contributes: from w ℓ₃ = w x₃ + neg₃ w */
            mq_poly_set_linear(eq, w, neg3 ? 1 : 0);

            /* Constant:
             * 1 + neg₁ + neg₂ + neg₃ + neg₁neg₂ + neg₁neg₃ + neg₂neg₃ */
            gf256 cnst = 1;
            if (neg1) cnst ^= 1;
            if (neg2) cnst ^= 1;
            if (neg3) cnst ^= 1;
            if (neg1 && neg2) cnst ^= 1;
            if (neg1 && neg3) cnst ^= 1;
            if (neg2 && neg3) cnst ^= 1;
            mq_poly_set_constant(eq, cnst);
        }

        /* Targets are zero */
        sys->targets[2 * c] = 0;
        sys->targets[2 * c + 1] = 0;
    }

    return sys;
}

/* ── Jacobian and Structure Analysis (L2, L8) ──────────────── */

size_t mq_jacobian_rank(const mq_system_t* sys, const gf256* x) {
    if (!sys || !x || sys->m == 0 || sys->n == 0) return 0;

    /* Jacobian J_ij = ∂p_i/∂x_j evaluated at x.
     * For quadratic p_i: ∂p_i/∂x_j = L_{i,j} + Σ_k Q_{i,j,k} x_k
     * where Q_{i,j,k} stems from quadratic form.
     * In char 2: derivative of x_j^2 = 2x_j = 0, so only cross-terms contribute.
     *
     * Build J as m×n matrix and compute rank via Gaussian elimination. */
    size_t m = sys->m, n = sys->n;
    gf256_matrix* J = gf256_matrix_alloc(m, n);
    if (!J) return 0;

    for (size_t i = 0; i < m; i++) {
        mq_poly_t* p = sys->equations->polys[i];
        for (size_t j = 0; j < n; j++) {
            gf256 deriv = p->linear[j]; /* from linear term */
            /* From quadratic terms: ∂/∂x_j (x_k x_l) = δ_{j,k} x_l + δ_{j,l} x_k
             * In char 2: derivative loses factor 2.
             * For Q stored upper-triangular:
             *   For j ≤ k: ∂/∂x_j (x_j x_k) = x_k
             *   For k < j: ∂/∂x_j (x_k x_j) = x_k */
            for (size_t k = 0; k < n; k++) {
                if (k < j) {
                    gf256 q = mq_poly_get_quadratic(p, k, j);
                    if (q != 0) deriv ^= gf256_mul(q, x[k]);
                } else if (k == j) {
                    /* diagonal x_j^2 → derivative = 2*x_j = 0 in char 2 */
                } else { /* k > j */
                    gf256 q = mq_poly_get_quadratic(p, j, k);
                    if (q != 0) deriv ^= gf256_mul(q, x[k]);
                }
            }
            J->data[i * J->cols + j] = deriv;
        }
    }

    /* Compute rank via Gaussian elimination on a copy */
    gf256* b = (gf256*)calloc(m, sizeof(gf256));
    size_t rank = gf256_gaussian_elim(J, b, m, n);
    free(b);
    gf256_matrix_free(J);
    return rank;
}

int mq_detect_oil_vinegar(const mq_system_t* sys, size_t o, size_t v) {
    if (!sys || o + v != sys->n) return 0;
    /* Check if all polynomials have the OV structure:
     * O×O quadratic coefficients must be zero. */
    size_t n = sys->n;
    for (size_t k = 0; k < sys->m; k++) {
        mq_poly_t* p = sys->equations->polys[k];
        for (size_t i = v; i < n; i++) {
            for (size_t j = i; j < n; j++) {
                if (mq_poly_get_quadratic(p, i, j) != 0) return 0;
            }
        }
    }
    return 1;
}

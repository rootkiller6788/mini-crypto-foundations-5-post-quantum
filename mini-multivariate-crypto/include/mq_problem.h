/*
 * mq_problem.h — Multivariate Quadratic (MQ) Problem
 *
 * The MQ problem is the computational foundation of multivariate cryptography.
 * Its conjectured hardness against both classical and quantum computers makes
 * multivariate schemes prime candidates for post-quantum cryptography.
 *
 * L1 Definition: MQ Problem
 *   Given: m quadratic polynomials p_1,...,p_m in n variables over finite field GF(q)
 *   Find: x ∈ GF(q)^n such that p_i(x) = 0 for all i = 1,...,m
 *
 * L2 Concepts:
 *   - Underdetermined (m < n): many solutions, used in encryption/trapdoor
 *   - Determined (m = n): unique solution in general
 *   - Overdetermined (m > n): unique or no solution, used in signatures
 *
 * L4 Theorem (Patarin-Goubin 1997):
 *   MQ is NP-complete over any finite field GF(q).
 *   Reduction from 3SAT via arithmetization of boolean circuits.
 *   The problem remains NP-hard even for q=2 and degree=2.
 *
 * L6 Canonical Problems:
 *   - MQ-Search: Find any x satisfying the system
 *   - MQ-Decision: Does there exist x satisfying the system?
 *
 * Complexity of Solving (L8):
 *   - Gröbner basis (F4/F5): O(2^{O(n)}) for dense systems
 *   - XL algorithm: O(n^{ωk}) for overdetermined m = εn^2
 *   - Hybrid approach: O(q^{k} × n^{ω(n-k)})
 *   - Quantum: Grover search gives O(q^{n/2}) vs classical O(q^n)
 *
 * NIST PQC Status (L9):
 *   - Rainbow (Round 3 finalist) → broken (Beullens 2022, Ward Beullens attack)
 *   - GeMSS (Round 3 alternate) → broken (Tao-Yang 2022)
 *   - UOV (unbroken): simplest, oldest, still secure with proper parameters
 *   - MAYO (Round 4): UOV variant with smaller keys
 *
 * Reference: Garey & Johnson (1979) "Computers and Intractability" AN9
 *            Ding, Gower & Schmidt (2006) "Multivariate Public Key Cryptosystems"
 *            NIST PQC Standardization, Round 3 Report (2022)
 * Courses: MIT 6.875 §13, Princeton COS 522 §10
 */

#ifndef MQ_PROBLEM_H
#define MQ_PROBLEM_H

#include "gf256.h"
#include "multivariate_poly.h"
#include <stddef.h>
#include <stdint.h>

/* ── MQ System Representation (L1, L3) ─────────────────── */

/* An MQ system is exactly an mq_map_t (m polys, n vars) */
/* Plus optionally target values y_1,...,y_m */

typedef struct {
    mq_map_t* equations;   /* m polynomials in n variables */
    gf256*    targets;     /* target values y_1,...,y_m (NULL = zero vector) */
    size_t    m;           /* number of equations */
    size_t    n;           /* number of variables */
} mq_system_t;

mq_system_t* mq_system_alloc(size_t m, size_t n);
void         mq_system_free(mq_system_t* sys);

/* ── MQ Problem Variants (L1) ──────────────────────────── */

/* MQ-Search: find x s.t. F(x) = y (or 0 if targets NULL)
 * Returns 1 if solution found, 0 if exhausted search */
int mq_search_bruteforce(gf256* solution, const mq_system_t* sys);

/* MQ-Decision: does there exist x s.t. F(x) = y?
 * Returns 1 (yes) or 0 (no) */
int mq_decision_bruteforce(const mq_system_t* sys);

/* ── System Construction (L5) ──────────────────────────── */

/* Generate random MQ system */
mq_system_t* mq_system_random(size_t m, size_t n);

/* Generate MQ system with known solution (for testing) */
mq_system_t* mq_system_with_solution(size_t m, size_t n,
                                      const gf256* x_solution);

/* ── Evaluation and Verification (L5) ──────────────────── */

/* Check if x satisfies the system: F(x) == y */
int mq_system_verify(const mq_system_t* sys, const gf256* x);

/* Compute residual: r_i = p_i(x) - y_i */
void mq_system_residual(gf256* residual, const mq_system_t* sys, const gf256* x);

/* ── Hardness Measures (L4, L8) ────────────────────────── */

/* Compute density: fraction of nonzero quadratic coefficients
 * ρ = (#nonzero Q entries) / (n(n+1)/2) */
double mq_system_density(const mq_system_t* sys);

/* Overdetermination ratio: m/n */
double mq_system_overdetermination(const mq_system_t* sys);

/* Estimate complexity of solving via Gröbner basis (L8)
 * Returns log2 of estimated operations.
 * Based on Bardet et al. (2003, 2010) complexity formulas. */
double mq_estimate_grobner_complexity(const mq_system_t* sys);

/* Estimate XL complexity */
double mq_estimate_xl_complexity(const mq_system_t* sys);

/* ── 3SAT → MQ Reduction (L4: Cook-Levin style) ───────── */

/* Encode a 3SAT instance as an MQ system over GF(2).
 * Variables: x_i (boolean) + auxiliary variables.
 * Each clause (ℓ₁∨ℓ₂∨ℓ₃) → quadratic equation.
 * Returns MQ system that is satisfiable iff 3SAT is. */
typedef struct {
    int*  clause_vars;   /* variable indices (signed: negative = negated) */
    int   num_clauses;
    int   num_vars;
} sat3_instance_t;

mq_system_t* mq_from_3sat(const sat3_instance_t* sat);

/* ── Under/Over Determined Analysis (L2) ───────────────── */

/* Rank of Jacobian at point x: J_ij = ∂p_i/∂x_j (x) */
size_t mq_jacobian_rank(const mq_system_t* sys, const gf256* x);

/* Check if system has "oil-vinegar" structure (for security analysis) */
int mq_detect_oil_vinegar(const mq_system_t* sys, size_t o, size_t v);

#endif /* MQ_PROBLEM_H */

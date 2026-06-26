/*
 * xl_grobner.h �� XL Algorithm & Grobner Basis Methods
 *
 * These are the primary algorithms for solving multivariate polynomial
 * systems (i.e., attacking MQ-based cryptosystems). Understanding them
 * is essential for parameter selection in multivariate crypto.
 *
 * L5 Algorithm �� XL (eXtended Linearization):
 *   Courtois-Klimov-Patarin-Youssef (Eurocrypt 2000)
 *   Given: m quadratic equations in n variables over GF(q)
 *   Algorithm:
 *     1. Choose degree bound D >= 2
 *     2. Multiply each equation by all monomials of degree <= D-2
 *        to generate new equations of degree <= D
 *     3. Linearize: treat all monomials of degree <= D as independent vars
 *     4. Solve the resulting linear system via Gaussian elimination
 *     5. If system has unique solution, extract it
 *   Complexity: O((n+D choose D)^w) where w approx 2.8
 *
 * L5 Algorithm �� F4 (Faugere, 1999):
 *   Buchberger-style Grobner basis computation using sparse linear algebra.
 *   Key innovation: batch S-polynomial reduction with Gaussian elimination.
 *
 * L5 Algorithm �� F5 (Faugere, 2002):
 *   Improved F4 with signature-based criteria to avoid zero reductions.
 *
 * L8 �� Degree of Regularity:
 *   For m = n + k quadratic equations over GF(q), the degree of regularity
 *   d_reg = ceil((n + k - 1) / k) + 1 (for k small, q large).
 *
 * L8 �� Hybrid Approach (Bettale-Faugere-Perret 2009):
 *   Fix k variables (guess values = q^k attempts), solve remaining n-k
 *   variables via F4/F5. Optimal k approx n/2.
 *
 * Reference: Courtois, Klimov, Patarin & Youssef (Eurocrypt 2000)
 *            Faugere (J. Symb. Comp. 1999) F4
 *            Bardet, Faugere & Salvy (2004) Grobner Complexity
 * Courses: ETH 263-4650, MIT 6.875
 */

#ifndef XL_GROBNER_H
#define XL_GROBNER_H

#include "gf256.h"
#include "multivariate_poly.h"
#include "mq_problem.h"
#include <stddef.h>
#include <stdint.h>

/* ���� Monomial Ordering (L3) ������������������������������������������������������������ */

typedef enum {
    MONO_LEX,
    MONO_GRLEX,
    MONO_GREVLEX
} mono_order_t;

typedef struct {
    size_t*  exps;
    size_t   n_vars;
} monomial_vec_t;

int monomial_cmp(const monomial_vec_t* a, const monomial_vec_t* b,
                  mono_order_t order);
size_t monomial_deg(const monomial_vec_t* m);

/* ���� Polynomial Representation for Grobner ������������������������������ */

typedef struct {
    gf256           coeff;
    monomial_vec_t  mono;
} term_t;

typedef struct {
    term_t*  terms;
    size_t   n_terms;
    size_t   n_vars;
    mono_order_t order;
} sparse_poly_t;

sparse_poly_t* sparse_poly_alloc(size_t n_vars, mono_order_t order);
void           sparse_poly_free(sparse_poly_t* p);
void           sparse_poly_add_term(sparse_poly_t* p, gf256 coeff,
                                     const size_t* exps);
gf256          sparse_poly_eval(const sparse_poly_t* p, const gf256* x);
void           sparse_poly_print(const sparse_poly_t* p);

/* ���� Grobner Basis Computation (L5) �������������������������������������������� */

sparse_poly_t** grobner_buchberger(sparse_poly_t** generators, size_t n_gens,
                                    size_t n_vars, mono_order_t order,
                                    size_t* basis_size);

sparse_poly_t** grobner_f4(sparse_poly_t** generators, size_t n_gens,
                            size_t n_vars, mono_order_t order,
                            size_t* basis_size);

int grobner_ideal_membership(const sparse_poly_t* f,
                              sparse_poly_t** basis, size_t basis_size);

/* ���� S-Polynomial (L3, L5) �������������������������������������������������������������� */

sparse_poly_t* grobner_spoly(const sparse_poly_t* f, const sparse_poly_t* g);

/* ���� Normal Form / Reduction (L5) ������������������������������������������������ */

sparse_poly_t* grobner_reduce(const sparse_poly_t* p,
                               sparse_poly_t** G, size_t n_G);

/* ���� XL Algorithm (L5) ���������������������������������������������������������������������� */

int xl_solve(gf256* solution,
             const mq_poly_t** equations, size_t m, size_t n,
             size_t D);

int xl_solve_iterative(gf256* solution,
                       const mq_poly_t** equations, size_t m, size_t n,
                       size_t max_D);

/* ���� Macaulay Matrix (L5) ���������������������������������������������������������������� */

typedef struct {
    gf256*   data;
    size_t   n_rows;
    size_t   n_cols;
} macaulay_matrix_t;

macaulay_matrix_t* macaulay_build(sparse_poly_t** eqns, size_t m,
                                   size_t n, size_t D);
void               macaulay_free(macaulay_matrix_t* M);
size_t             macaulay_rank(macaulay_matrix_t* M);

/* ���� Degree of Regularity (L8) ������������������������������������������������������ */

size_t degree_of_regularity(size_t n, size_t m);

/* ���� Hilbert Series (L8) ������������������������������������������������������������������ */

int hilbert_series_coeff(size_t n, size_t m, size_t d,
                          double* coeff);

/* ���� Hybrid Approach (L8) ���������������������������������������������������������������� */

size_t hybrid_optimal_k(size_t n, size_t m);

#endif /* XL_GROBNER_H */

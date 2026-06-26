/*
 * multivariate_poly.h — Multivariate Polynomials over GF(256)
 *
 * Defines multivariate polynomial structures, evaluation, composition,
 * and the central object of multivariate cryptography: the polynomial map.
 *
 * A multivariate quadratic polynomial in n variables over GF(256):
 *   f(x_1,...,x_n) = Σ a_i·x_i + Σ b_{i,j}·x_i·x_j + c
 *
 * In matrix form (L3):
 *   f(x) = x^T · Q · x + L · x + c
 *   where Q is n×n upper-triangular matrix, L is n-vector, c ∈ GF(256)
 *
 * Central objects in multivariate crypto (L1, L2):
 *   P = (p_1, ..., p_m) : GF(256)^n → GF(256)^m   (public map)
 *   S : GF(256)^n → GF(256)^n  (affine secret transformation)
 *   T : GF(256)^m → GF(256)^m  (affine secret transformation)
 *   F = T ∘ P ∘ S  (central map, easy to invert)
 *
 * Security (L4):
 *   MQ Problem: Given m quadratic polynomials p_1,...,p_m in n variables
 *   over GF(q), find x ∈ GF(q)^n s.t. p_i(x) = 0 for all i.
 *   NP-complete over any finite field (Garey-Johnson 1979, AN9).
 *
 * Reference: Ding, Gower & Schmidt, "Multivariate Public Key Cryptosystems"
 *            (2006) §2.2-2.4
 *            Patarin, "Hidden Fields Equations and Isomorphisms of
 *            Polynomials" (Eurocrypt 1996)
 * Courses: MIT 6.875 §13, Berkeley CS276 (Cryptography)
 */

#ifndef MULTIVARIATE_POLY_H
#define MULTIVARIATE_POLY_H

#include "gf256.h"
#include <stddef.h>
#include <stdint.h>

/* ── Monomial Types (L3) ───────────────────────────────── */

/* A monomial: coeff × x_i × x_j or coeff × x_i or coeff */
typedef enum {
    MONO_CONSTANT,
    MONO_LINEAR,    /* coeff × x_i */
    MONO_QUADRATIC  /* coeff × x_i × x_j */
} mono_type_t;

typedef struct {
    mono_type_t type;
    gf256       coeff;
    size_t      var_i;      /* index of first variable (0-based) */
    size_t      var_j;      /* index of second variable (or same for linear) */
} monomial_t;

/* ── Multivariate Quadratic Polynomial (L3) ────────────── */

typedef struct {
    size_t       n_vars;       /* number of variables */
    gf256*       linear;       /* linear coefficients L[0..n-1] */
    gf256*       quadratic;    /* upper-tri quadratic form Q[i*n + j] for i≤j */
    gf256        constant;     /* constant term */
} mq_poly_t;

/* Allocate a zero polynomial in n variables */
mq_poly_t* mq_poly_alloc(size_t n_vars);
void       mq_poly_free(mq_poly_t* p);

/* Deep copy */
mq_poly_t* mq_poly_copy(const mq_poly_t* src);

/* ── Polynomial Evaluation (L3, L5) ────────────────────── */

/* Evaluate p(x) at point x[0..n_vars-1] */
gf256 mq_poly_eval(const mq_poly_t* p, const gf256* x);

/* Evaluate polynomial from monomial representation */
gf256 mq_poly_eval_mono(const mq_poly_t* p, const gf256* x);

/* ── Polynomial Construction (L3, L5) ──────────────────── */

/* Set linear coefficient */
void  mq_poly_set_linear(mq_poly_t* p, size_t var, gf256 coeff);

/* Set quadratic coefficient for x_var_i × x_var_j (i ≤ j) */
void  mq_poly_set_quadratic(mq_poly_t* p, size_t var_i, size_t var_j, gf256 coeff);

/* Set constant term */
void  mq_poly_set_constant(mq_poly_t* p, gf256 c);

/* Get coefficient */
gf256 mq_poly_get_linear(const mq_poly_t* p, size_t var);
gf256 mq_poly_get_quadratic(const mq_poly_t* p, size_t var_i, size_t var_j);
gf256 mq_poly_get_constant(const mq_poly_t* p);

/* ── Polynomial Arithmetic (L3) ────────────────────────── */

/* p3 = p1 + p2 (component-wise) */
void mq_poly_add(mq_poly_t* p3, const mq_poly_t* p1, const mq_poly_t* p2);

/* p3 = p1 - p2 */
void mq_poly_sub(mq_poly_t* p3, const mq_poly_t* p1, const mq_poly_t* p2);

/* p3 = scalar * p1 */
void mq_poly_scalar_mul(mq_poly_t* p3, const mq_poly_t* p1, gf256 scalar);

/* ── Polynomial Maps (L2, L3) ──────────────────────────── */

/* A system of m quadratic polynomials in n variables:
 * F: GF(256)^n → GF(256)^m */
typedef struct {
    size_t      m;          /* number of outputs (polynomials) */
    size_t      n;          /* number of variables (inputs) */
    mq_poly_t** polys;      /* array of m polynomials */
} mq_map_t;

mq_map_t* mq_map_alloc(size_t m, size_t n);
void      mq_map_free(mq_map_t* map);
mq_map_t* mq_map_copy(const mq_map_t* src);

/* Evaluate map: y = F(x) */
void mq_map_eval(gf256* y, const mq_map_t* F, const gf256* x);

/* ── Affine Transformations (L2, L5) ───────────────────── */

/* S(x) = A·x + b  where A is invertible n×n matrix, b is n-vector */
typedef struct {
    gf256_matrix* A;       /* n×n invertible matrix */
    gf256*        b;       /* n-vector translation */
    size_t        dim;     /* dimension n */
} affine_transform_t;

affine_transform_t* affine_alloc(size_t dim);
void                affine_free(affine_transform_t* S);
void                affine_apply(gf256* y, const affine_transform_t* S, const gf256* x);
/* Apply inverse: y = S^{-1}(x) = A^{-1}(x - b) */
void                affine_inv_apply(gf256* y, const affine_transform_t* S, const gf256* x);

/* ── Polynomial Composition (L3, L5) ───────────────────── */

/* Compose: G(x) = F(S(x)) = F(A·x + b)
 * Given map F: GF^n → GF^m and affine S: GF^n → GF^n,
 * produce map G: GF^n → GF^m */
mq_map_t* mq_map_compose_affine(const mq_map_t* F, const affine_transform_t* S);

/* Compose on output: G = T ∘ F, i.e., G(x) = C·F(x) + d
 * Given map F: GF^n → GF^m and affine T: GF^m → GF^m */
mq_map_t* mq_map_affine_compose(const affine_transform_t* T, const mq_map_t* F);

/* Full composition: P = T ∘ F ∘ S
 * Central to all multivariate cryptosystems */
mq_map_t* mq_map_full_compose(const affine_transform_t* T,
                               const mq_map_t* F,
                               const affine_transform_t* S);

/* ── Random Generation (L5) ────────────────────────────── */

/* Generate random quadratic polynomial */
void mq_poly_random(mq_poly_t* p);

/* Generate random polynomial map F: GF^n → GF^m */
void mq_map_random(mq_map_t* map);

/* Generate random invertible affine transformation */
void affine_random_invertible(affine_transform_t* S);

/* ── Utility (L3) ──────────────────────────────────────── */

/* Polynomial degree (always ≤ 2 for MQ) */
int mq_poly_degree(const mq_poly_t* p);

/* Check if polynomial is homogeneous (no linear or constant terms) */
int mq_poly_is_homogeneous(const mq_poly_t* p);

/* Print polynomial in human-readable form */
void mq_poly_print(const mq_poly_t* p);
void mq_map_print(const mq_map_t* map);

#endif /* MULTIVARIATE_POLY_H */

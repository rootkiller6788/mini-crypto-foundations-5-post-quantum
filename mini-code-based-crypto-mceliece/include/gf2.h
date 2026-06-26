/**
 * gf2.h — Binary Field GF(2) Operations
 *
 * Implements the fundamental arithmetic of GF(2), which underlies
 * all code-based cryptography. Every operation in linear codes over
 * GF(2) reduces to XOR and AND at the bit level.
 *
 * Mathematical foundation:
 *   GF(2) = ({0, 1}, +, ×) where + is XOR and × is AND
 *   Characteristic 2: a + a = 0 for all a ∈ GF(2)
 *   -a = a, a^{-1} = a for a ≠ 0
 *
 * Reference: MacWilliams & Sloane, "The Theory of Error-Correcting
 *   Codes", North-Holland, 1977, Chapter 1.
 *
 * Knowledge coverage:
 *   L1: GF(2) field, GF(2) vector, GF(2) matrix definitions
 *   L2: Binary arithmetic, XOR addition, linear dependence over GF(2)
 *   L3: Field axioms, vector space F_2^n, matrix algebra over GF(2)
 */

#ifndef GF2_H
#define GF2_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* L1: GF(2) element — a single bit, 0 or 1 */
typedef uint8_t gf2_t;

/* L1: GF(2) Vector — v ∈ F_2^n, stored as packed bits (LSB first per byte) */
typedef struct {
    size_t  length;
    uint8_t *bits;
} gf2vec_t;

/* L1: GF(2) Matrix — m×n matrix over F_2, stored row-major, packed bits */
typedef struct {
    size_t   rows;
    size_t   cols;
    uint8_t  **data;
} gf2mat_t;

/* ===================================================================
 * L2-L3: GF(2) Element Operations
 * =================================================================== */

/* gf2_add: a + b (mod 2). Identical to XOR. O(1). */
gf2_t gf2_add(gf2_t a, gf2_t b);

/* gf2_mul: a × b (mod 2). Identical to AND. O(1). */
gf2_t gf2_mul(gf2_t a, gf2_t b);

/* gf2_inv: multiplicative inverse. gf2_inv(1)=1. O(1). */
gf2_t gf2_inv(gf2_t a);

/* ===================================================================
 * L3: GF(2) Vector Operations (structure of F_2^n)
 * =================================================================== */

gf2vec_t* gf2vec_alloc(size_t n);
void      gf2vec_free(gf2vec_t *v);
gf2_t     gf2vec_get(const gf2vec_t *v, size_t i);
void      gf2vec_set(gf2vec_t *v, size_t i, gf2_t val);

/* Vector addition: w_i = u_i ⊕ v_i. F_2^n is an elementary abelian 2-group. */
gf2vec_t* gf2vec_add(const gf2vec_t *u, const gf2vec_t *v);

/* Dot product over GF(2): Σ u_i v_i mod 2. Standard bilinear form. */
gf2_t     gf2vec_dot(const gf2vec_t *u, const gf2vec_t *v);

/* Hamming weight: wt(v) = number of 1s. Defines Hamming metric. */
size_t    gf2vec_weight(const gf2vec_t *v);

/* Hamming distance: d(u,v) = wt(u ⊕ v). */
size_t    gf2vec_distance(const gf2vec_t *u, const gf2vec_t *v);

int       gf2vec_is_zero(const gf2vec_t *v);
gf2vec_t* gf2vec_copy(const gf2vec_t *v);
gf2vec_t* gf2vec_random(size_t n);
int       gf2vec_equal(const gf2vec_t *u, const gf2vec_t *v);
void      gf2vec_print(const gf2vec_t *v);

/* ===================================================================
 * L3: GF(2) Matrix Operations (matrix algebra over F_2)
 * =================================================================== */

gf2mat_t* gf2mat_alloc(size_t rows, size_t cols);
void      gf2mat_free(gf2mat_t *M);
gf2_t     gf2mat_get(const gf2mat_t *M, size_t i, size_t j);
void      gf2mat_set(gf2mat_t *M, size_t i, size_t j, gf2_t val);
const uint8_t* gf2mat_get_row(const gf2mat_t *M, size_t i);
void      gf2mat_set_row(gf2mat_t *M, size_t i, const gf2vec_t *row);

/* Matrix-vector product: y = M × v over GF(2). Fundamental for encoding. */
gf2vec_t* gf2mat_mul_vec(const gf2mat_t *M, const gf2vec_t *v);

/* Matrix multiplication: C = A × B over GF(2). */
gf2mat_t* gf2mat_mul(const gf2mat_t *A, const gf2mat_t *B);

/* Matrix addition: C = A ⊕ B (element-wise XOR). */
gf2mat_t* gf2mat_add(const gf2mat_t *A, const gf2mat_t *B);

/* Matrix transpose: B = A^T. */
gf2mat_t* gf2mat_transpose(const gf2mat_t *A);

/* Horizontal concatenation: C = [A | B]. */
gf2mat_t* gf2mat_concatenate(const gf2mat_t *A, const gf2mat_t *B);

/* Extract submatrix from M. */
gf2mat_t* gf2mat_submatrix(const gf2mat_t *M,
                           size_t r_start, size_t r_end,
                           size_t c_start, size_t c_end);

/* Rank via Gaussian elimination over GF(2). */
size_t    gf2mat_rank(gf2mat_t *M);

/* Transform to systematic form [I_k | P]. Returns 0 on success. */
int       gf2mat_systematic_form(gf2mat_t *M);

/* Inverse of a square GF(2) matrix via Gauss-Jordan. */
gf2mat_t* gf2mat_inverse(const gf2mat_t *M);

gf2mat_t* gf2mat_copy(const gf2mat_t *M);
int       gf2mat_is_zero(const gf2mat_t *M);
gf2mat_t* gf2mat_random(size_t rows, size_t cols);
gf2mat_t* gf2mat_identity(size_t n);

/* Generate random n×n permutation matrix (Fisher-Yates shuffle). */
gf2mat_t* gf2mat_permutation(size_t n);

void      gf2mat_print(const gf2mat_t *M);
int       gf2mat_equal(const gf2mat_t *A, const gf2mat_t *B);

#endif /* GF2_H */

/*
 * gf256.h — GF(256) Finite Field Operations
 *
 * GF(256) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)
 * This is the AES irreducible polynomial, chosen for hardware efficiency
 * and availability of x86 carry-less multiply instructions (PCLMULQDQ).
 *
 * In multivariate cryptography, GF(256) is the most common base field:
 *  - Oil-and-Vinegar (Kipnis-Patarin 1998): GF(256) for O, V layers
 *  - Rainbow (Ding-Schmidt 2005): GF(256) for all layers
 *  - HFE (Patarin 1996): GF(2^n) extension field deg 1-20, base = GF(256)
 *  - GeMSS (Casanova et al. 2017): GF(2) but multivariate polynomials over it
 *
 * Mathematical Structure (L3):
 *   (GF(256), +, ×) is the unique finite field of order 256.
 *   Additive group: (Z/2Z)^8  (vector space of dim 8 over GF(2))
 *   Multiplicative group: cyclic of order 255
 *
 *   For any a ∈ GF(256)*: a^255 = 1
 *
 * Reference: Lidl & Niederreiter, "Finite Fields" (1996) §2.3
 *            AES FIPS 197, Appendix C
 * Courses: MIT 6.875 (Cryptography), Stanford CS355 (Advanced Crypto)
 */

#ifndef GF256_H
#define GF256_H

#include <stdint.h>
#include <stddef.h>

typedef uint8_t gf256;

#define GF256_ORDER    256
#define GF256_CHAR     2
#define GF256_IRRED    0x11B

/* ── Core Field Operations (L3) ────────────────────────── */

gf256 gf256_add(gf256 a, gf256 b);
gf256 gf256_sub(gf256 a, gf256 b);
gf256 gf256_mul(gf256 a, gf256 b);
gf256 gf256_inv(gf256 a);
gf256 gf256_div(gf256 a, gf256 b);
gf256 gf256_square(gf256 a);
gf256 gf256_sqrt(gf256 a);
gf256 gf256_pow(gf256 a, uint8_t n);
gf256 gf256_trace(gf256 a);
gf256 gf256_norm(gf256 a);

/* ── Vector Operations (L3) ────────────────────────────── */

void gf256_vec_add(gf256* dst, const gf256* a, const gf256* b, size_t n);
void gf256_vec_scalar_mul(gf256* dst, const gf256* src, gf256 scalar, size_t n);
gf256 gf256_vec_dot(const gf256* a, const gf256* b, size_t n);
void gf256_linear_comb(gf256* dst, const gf256* coeffs,
                       const gf256** vectors, size_t n_vecs, size_t dim);

/* ── Matrix Operations (L3) ────────────────────────────── */

typedef struct {
    gf256* data;
    size_t rows;
    size_t cols;
} gf256_matrix;

gf256_matrix* gf256_matrix_alloc(size_t rows, size_t cols);
void          gf256_matrix_free(gf256_matrix* m);
gf256_matrix* gf256_matrix_mul(const gf256_matrix* a, const gf256_matrix* b);
void gf256_mat_vec_mul(gf256* y, const gf256_matrix* a, const gf256* x);
size_t gf256_gaussian_elim(gf256_matrix* a, gf256* b, size_t m, size_t n);
gf256_matrix* gf256_matrix_inv(const gf256_matrix* m);
gf256 gf256_matrix_det(const gf256_matrix* m);
gf256_matrix* gf256_matrix_transpose(const gf256_matrix* m);

/* ── Univariate Polynomial over GF(256) ────────────────── */

typedef struct {
    gf256* coeffs;
    size_t degree;
} gf256_poly;

gf256_poly* gf256_poly_alloc(size_t degree);
void        gf256_poly_free(gf256_poly* p);
gf256       gf256_poly_eval(const gf256_poly* p, gf256 x);
void        gf256_poly_add(gf256_poly* dst, const gf256_poly* a, const gf256_poly* b);
void        gf256_poly_mul(gf256_poly* dst, const gf256_poly* a, const gf256_poly* b);
void        gf256_poly_div(gf256_poly* q, gf256_poly* r,
                           const gf256_poly* a, const gf256_poly* b);
gf256_poly* gf256_poly_gcd(const gf256_poly* a, const gf256_poly* b);

/* ── Utility ───────────────────────────────────────────── */

void gf256_from_u32(gf256 out[4], uint32_t val);
int  gf256_is_zero(gf256 a);
int  gf256_is_one(gf256 a);
void gf256_print(gf256 a);

#endif /* GF256_H */

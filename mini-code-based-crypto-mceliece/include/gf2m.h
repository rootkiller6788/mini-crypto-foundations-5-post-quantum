/**
 * gf2m.h ? Extension Field GF(2^m) Operations
 *
 * Implements arithmetic in Galois field GF(2^m), the algebraic
 * foundation for Goppa codes and McEliece cryptography.
 *
 * Elements of GF(2^m) are polynomials over GF(2) of degree < m,
 * represented as m-bit integers modulo an irreducible polynomial p(x).
 *
 * Mathematical foundation:
 *   GF(2^m) ? GF(2)[x] / (p(x)), p irreducible, deg(p) = m
 *   (GF(2^m), +) ? (Z_2)^m, characteristic 2
 *   (GF(2^m)*, ?) ? Z_{2^m-1}, cyclic group
 *
 * Reference: Lidl & Niederreiter, "Finite Fields", Cambridge, 1997.
 *   McEliece, "Finite Fields for Computer Scientists and Engineers", 1987.
 *
 * Knowledge coverage:
 *   L1: GF(2^m) element type, irreducible polynomial
 *   L2: Extension field, primitive elements, field trace
 *   L3: Polynomial basis, modular reduction, Frobenius map
 */

#ifndef GF2M_H
#define GF2M_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

/* L1: GF(2^m) element, m-bit unsigned int (supports m <= 31) */
typedef uint32_t gf2m_t;

/* L1: GF(2^m) field descriptor with log/exp tables */
typedef struct {
    int      m;
    uint32_t modulus;
    uint32_t mask;
    int      is_primitive;
    uint32_t *log_table;
    uint32_t *exp_table;
    uint32_t  primitive_elem;
} gf2m_field_t;

/* ===================================================================
 * L2-L3: Field Construction & Core Operations
 * =================================================================== */

gf2m_field_t* gf2m_field_init(int m, uint32_t modulus);
void          gf2m_field_free(gf2m_field_t *field);

/* Addition = XOR (characteristic 2), O(1) */
gf2m_t gf2m_add(const gf2m_field_t *field, gf2m_t a, gf2m_t b);
gf2m_t gf2m_sub(const gf2m_field_t *field, gf2m_t a, gf2m_t b);

/* Multiplication via log/exp tables (O(1)) or polynomial (O(m^2)) */
gf2m_t gf2m_mul(const gf2m_field_t *field, gf2m_t a, gf2m_t b);

/* Multiplicative inverse via tables or extended Euclidean, O(1)/O(m^3) */
gf2m_t gf2m_inv(const gf2m_field_t *field, gf2m_t a);

/* Power a^e, O(log e) */
gf2m_t gf2m_pow(const gf2m_field_t *field, gf2m_t a, int e);

/* Square root in characteristic 2: sqrt(a) = a^{2^{m-1}} */
gf2m_t gf2m_sqrt(const gf2m_field_t *field, gf2m_t a);

/* Absolute trace: Tr(a) = sum_{i=0}^{m-1} a^{2^i} in GF(2) */
gf2m_t gf2m_trace(const gf2m_field_t *field, gf2m_t a);

int  gf2m_is_zero(gf2m_t a);
int  gf2m_is_one(gf2m_t a);
int  gf2m_equal(gf2m_t a, gf2m_t b);
void gf2m_print(gf2m_t a, int m);
gf2m_t gf2m_from_int(int val);

/* ===================================================================
 * L5: GF(2^m) Polynomial Arithmetic
 * =================================================================== */

typedef struct {
    int      degree;   /* -1 for zero polynomial */
    gf2m_t  *coeff;
} gf2m_poly_t;

gf2m_poly_t* gf2m_poly_alloc(int degree);
void         gf2m_poly_free(gf2m_poly_t *p);
gf2m_poly_t* gf2m_poly_copy(const gf2m_poly_t *p);

/* Polynomial addition: coefficient-wise XOR, O(max(deg(f),deg(g))) */
gf2m_poly_t* gf2m_poly_add(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g);

/* Polynomial multiplication: convolution with GF(2^m) arithmetic */
gf2m_poly_t* gf2m_poly_mul(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g);

/* Polynomial remainder: f mod g, O(deg(f)*deg(g)) */
gf2m_poly_t* gf2m_poly_mod(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g);

/* Polynomial GCD via extended Euclidean algorithm */
gf2m_poly_t* gf2m_poly_gcd(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g);

/* Horner evaluation: f(x), O(deg(f)) */
gf2m_t gf2m_poly_eval(const gf2m_field_t *field,
                       const gf2m_poly_t *p, gf2m_t x);

/* Formal derivative in characteristic 2: f'(x) = sum_{i odd} c_i x^{i-1} */
gf2m_poly_t* gf2m_poly_derivative(const gf2m_field_t *field,
                                   const gf2m_poly_t *p);

int  gf2m_poly_is_zero(const gf2m_poly_t *p);
void gf2m_poly_print(const gf2m_poly_t *p, int m);

#endif /* GF2M_H */

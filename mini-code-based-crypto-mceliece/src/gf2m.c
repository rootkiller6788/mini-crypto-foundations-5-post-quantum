/**
 * gf2m.c -- Extension Field GF(2^m) Operations Implementation
 *
 * Implements arithmetic in GF(2^m), the algebraic foundation for
 * Goppa codes and the McEliece cryptosystem.
 *
 * GF(2^m) = GF(2)[x] / (p(x)) where p(x) is irreducible of degree m.
 * Elements are m-bit integers: bits represent polynomial coefficients.
 *
 * Key properties:
 *   - (GF(2^m), +) = (Z_2)^m, characteristic 2, addition = XOR
 *   - (GF(2^m)*, *) = Z_{2^m-1}, cyclic multiplicative group
 *   - Frobenius: phi(a) = a^2 is a field automorphism
 *   - Trace: Tr(a) = sum_{i=0}^{m-1} a^{2^i} in GF(2)
 *
 * Reference: Lidl & Niederreiter, "Finite Fields", Cambridge, 1997.
 *
 * Knowledge coverage:
 *   L1: GF(2^m) element type (gf2m_t), field descriptor struct
 *   L2: Extension field, primitive elements, cyclic group
 *   L3: Polynomial basis, Frobenius map, trace function
 *   L5: Log/exp tables, polynomial arithmetic over GF(2^m)
 */

#include "gf2m.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/* Standard irreducible polynomials for m <= 16.
 * Bitmask format: bit i = coefficient of x^i.
 * e.g., m=3: x^3 + x + 1 = 0b1011 = 0xB = 11
 *
 * These minimal polynomials define prime fields GF(2^m).
 * All are primitive: alpha = x = 0x02 is a primitive element.
 * Sources: Lidl & Niederreiter, Table C; NIST FIPS 186-4 App D. */
static const uint32_t IRRED_POLY[] = {
    0,          /* m=0 unused */
    0,          /* m=1 unused */
    0x7,        /* m=2: x^2 + x + 1 */
    0xB,        /* m=3: x^3 + x + 1 */
    0x13,       /* m=4: x^4 + x + 1 */
    0x25,       /* m=5: x^5 + x^2 + 1 */
    0x43,       /* m=6: x^6 + x + 1 */
    0x83,       /* m=7: x^7 + x + 1 */
    0x11B,      /* m=8: x^8+x^4+x^3+x+1 (AES) */
    0x213,      /* m=9: x^9 + x^4 + 1 */
    0x409,      /* m=10: x^10 + x^3 + 1 */
    0x805,      /* m=11: x^11 + x^2 + 1 */
    0x1053,     /* m=12: x^12+x^6+x^4+x+1 */
    0x201B,     /* m=13: x^13+x^4+x^3+x+1 */
    0x4443,     /* m=14: x^14+x^10+x^6+x+1 */
    0x8003,     /* m=15: x^15 + x + 1 */
    0x1100B,    /* m=16: x^16+x^12+x^3+x+1 */
};

#define MAX_M 16

/* Build log/exp tables for O(1) field arithmetic.
 *
 * log_table[a] = e such that alpha^e = a (where alpha = 0x02).
 * exp_table[e] = alpha^e.
 * log(0) is set to 2^m-1 as sentinel value.
 *
 * Multiplication: a*b = exp[(log[a]+log[b]) mod (2^m-1)]
 * Inversion:      a^{-1} = exp[(2^m-1) - log[a]]
 *
 * Complexity: O(2^m) time, O(2^m) memory.
 * Reference: Lidl & Niederreiter, Sec 2.3. */
static int build_tables(gf2m_field_t *field) {
    int m = field->m;
    uint32_t order = (uint32_t)(1u << m);

    field->log_table = (uint32_t*)malloc(order * sizeof(uint32_t));
    field->exp_table = (uint32_t*)malloc(order * sizeof(uint32_t));
    if (!field->log_table || !field->exp_table) return -1;

    /* Initialize: log(0) = order-1 as sentinel */
    for (uint32_t i = 0; i < order; i++)
        field->log_table[i] = order - 1;
    field->exp_table[0] = 1;  /* alpha^0 = 1 */

    uint32_t val = 1;
    for (uint32_t e = 0; e < order - 1; e++) {
        field->exp_table[e] = val;
        field->log_table[val] = e;
        /* Multiply val by x (shift left, XOR modulus if overflow) */
        val <<= 1;
        if (val & (1u << m))
            val ^= field->modulus;
    }
    field->exp_table[order - 1] = 1;
    field->primitive_elem = 2;
    field->is_primitive = 1;
    return 0;
}

/**
 * gf2m_field_init -- Initialize GF(2^m) field descriptor.
 * If modulus == 0, uses standard irreducible polynomial from table.
 * Returns NULL if m < 2, m > 16, or memory allocation fails.
 */
gf2m_field_t* gf2m_field_init(int m, uint32_t modulus) {
    if (m < 2 || m > MAX_M) return NULL;
    gf2m_field_t *f = (gf2m_field_t*)calloc(1, sizeof(gf2m_field_t));
    if (!f) return NULL;
    f->m = m;
    f->modulus = modulus ? modulus : IRRED_POLY[m];
    f->mask = (1u << m) - 1;

    if (build_tables(f) != 0) {
        free(f->log_table); free(f->exp_table); free(f);
        return NULL;
    }
    return f;
}

void gf2m_field_free(gf2m_field_t *field) {
    if (!field) return;
    free(field->log_table);
    free(field->exp_table);
    free(field);
}

/* ===================================================================
 * L2-L3: Core GF(2^m) Element Arithmetic
 * =================================================================== */

/* Addition = XOR (characteristic 2). O(1). */
gf2m_t gf2m_add(const gf2m_field_t *field, gf2m_t a, gf2m_t b) {
    (void)field;
    return (a ^ b) & field->mask;
}

/* Subtraction = Addition in characteristic 2. */
gf2m_t gf2m_sub(const gf2m_field_t *field, gf2m_t a, gf2m_t b) {
    return gf2m_add(field, a, b);
}

/* Multiplication via log/exp tables: O(1).
 * a*b = exp_table[(log_table[a] + log_table[b]) mod (2^m-1)] */
gf2m_t gf2m_mul(const gf2m_field_t *field, gf2m_t a, gf2m_t b) {
    if (a == 0 || b == 0) return 0;
    uint32_t order = (uint32_t)(1u << field->m);
    uint32_t log_prod = field->log_table[a] + field->log_table[b];
    if (log_prod >= order - 1)
        log_prod -= (order - 1);
    return field->exp_table[log_prod];
}

/* Multiplicative inverse: a^{-1} = a^{2^m-2} = exp(-log(a)).
 * Fermat's Little Theorem for finite fields: a^{q-1} = 1 for a != 0.
 * Thus a^{-1} = a^{q-2}. O(1). */
gf2m_t gf2m_inv(const gf2m_field_t *field, gf2m_t a) {
    if (a == 0) return 0;
    uint32_t order = (uint32_t)(1u << field->m);
    return field->exp_table[(order - 1) - field->log_table[a]];
}

/* Power a^e via modular exponentiation on the log.
 * a^e = exp(e * log(a) mod (2^m-1)).
 * Handles negative e via modular arithmetic. O(1). */
gf2m_t gf2m_pow(const gf2m_field_t *field, gf2m_t a, int e) {
    if (a == 0) return (e == 0) ? 1 : 0;
    if (e == 0) return 1;
    uint32_t order = (uint32_t)(1u << field->m);
    int64_t log_exp = ((int64_t)e * (int64_t)field->log_table[a]) % (int64_t)(order - 1);
    if (log_exp < 0) log_exp += (int64_t)(order - 1);
    return field->exp_table[(uint32_t)log_exp];
}

/* Square root in characteristic 2: sqrt(a) = a^{2^{m-1}}.
 * Frobenius map x -> x^2 is a bijection on GF(2^m).
 * Applying m-1 times gives the unique square root.
 * Exponent = 2^{m-1} = order/2. O(1). */
gf2m_t gf2m_sqrt(const gf2m_field_t *field, gf2m_t a) {
    if (a == 0) return 0;
    uint32_t order = (uint32_t)(1u << field->m);
    int64_t log_sqrt = ((int64_t)(order / 2) * (int64_t)field->log_table[a]) % (int64_t)(order - 1);
    return field->exp_table[(uint32_t)log_sqrt];
}

/* Absolute trace: Tr(a) = sum a^{2^i} in GF(2).
 *
 * Properties:
 *   - GF(2)-linear: Tr(a+b) = Tr(a) XOR Tr(b)
 *   - Frobenius-invariant: Tr(a^2) = Tr(a)
 *   - Exactly half of GF(2^m) elements have trace 0
 *
 * Algorithm: Repeated squaring (Frobenius).
 * Complexity: O(m). Reference: Lidl & Niederreiter, Def 2.22. */
gf2m_t gf2m_trace(const gf2m_field_t *field, gf2m_t a) {
    gf2m_t tr = 0;
    gf2m_t cur = a;
    for (int i = 0; i < field->m; i++) {
        tr ^= cur;
        cur = gf2m_mul(field, cur, cur);
    }
    return tr & 1;  /* Result in GF(2) */
}

int gf2m_is_zero(gf2m_t a)  { return a == 0; }
int gf2m_is_one(gf2m_t a)   { return a == 1; }
int gf2m_equal(gf2m_t a, gf2m_t b) { return a == b; }

void gf2m_print(gf2m_t a, int m) {
    printf("GF(2^%d)[0x%0*x]", m, (m + 3) / 4, a);
}

gf2m_t gf2m_from_int(int val) {
    return (uint32_t)(val & 0xFFFF);
}

/* ===================================================================
 * L5: GF(2^m) Polynomial Arithmetic
 *
 * Polynomials f(x) = sum c_i x^i, c_i in GF(2^m).
 * Essential for Goppa polynomials g(x), syndrome polynomials S(x),
 * and solving the key equation in Patterson's decoding.
 * =================================================================== */

gf2m_poly_t* gf2m_poly_alloc(int degree) {
    gf2m_poly_t *p = (gf2m_poly_t*)malloc(sizeof(gf2m_poly_t));
    if (!p) return NULL;
    p->degree = degree;
    if (degree >= 0) {
        p->coeff = (gf2m_t*)calloc((size_t)(degree + 1), sizeof(gf2m_t));
        if (!p->coeff) { free(p); return NULL; }
    } else {
        p->coeff = NULL;
    }
    return p;
}

void gf2m_poly_free(gf2m_poly_t *p) {
    if (!p) return;
    free(p->coeff);
    free(p);
}

gf2m_poly_t* gf2m_poly_copy(const gf2m_poly_t *p) {
    if (!p) return NULL;
    gf2m_poly_t *cpy = gf2m_poly_alloc(p->degree);
    if (!cpy) return NULL;
    if (p->degree >= 0)
        memcpy(cpy->coeff, p->coeff,
               (size_t)(p->degree + 1) * sizeof(gf2m_t));
    return cpy;
}

/* Polynomial addition: (f+g)(x), coefficient-wise XOR.
 * Complexity: O(max(deg_f, deg_g)). */
gf2m_poly_t* gf2m_poly_add(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g) {
    if (!f || !g) return NULL;
    int max_d = (f->degree > g->degree) ? f->degree : g->degree;
    gf2m_poly_t *r = gf2m_poly_alloc(max_d);
    if (!r) return NULL;
    for (int i = 0; i <= max_d; i++) {
        gf2m_t ci = (i <= f->degree) ? f->coeff[i] : 0;
        gf2m_t cj = (i <= g->degree) ? g->coeff[i] : 0;
        r->coeff[i] = gf2m_add(field, ci, cj);
    }
    while (r->degree >= 0 && r->coeff[r->degree] == 0)
        r->degree--;
    return r;
}

/* Polynomial multiplication: convolution.
 * (f*g)(x) = sum_{k} (sum_{i+j=k} f_i * g_j) x^k
 * Complexity: O(deg_f * deg_g). */
gf2m_poly_t* gf2m_poly_mul(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g) {
    if (!f || !g) return NULL;
    if (f->degree < 0 || g->degree < 0)
        return gf2m_poly_alloc(-1);
    int d = f->degree + g->degree;
    gf2m_poly_t *r = gf2m_poly_alloc(d);
    if (!r) return NULL;
    for (int i = 0; i <= d; i++) r->coeff[i] = 0;
    for (int i = 0; i <= f->degree; i++) {
        for (int j = 0; j <= g->degree; j++) {
            gf2m_t prod = gf2m_mul(field, f->coeff[i], g->coeff[j]);
            r->coeff[i + j] = gf2m_add(field, r->coeff[i + j], prod);
        }
    }
    while (r->degree >= 0 && r->coeff[r->degree] == 0)
        r->degree--;
    return r;
}

/* Polynomial remainder: f mod g via long division.
 * Complexity: O(deg(f) * deg(g)). */
gf2m_poly_t* gf2m_poly_mod(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g) {
    if (!f || !g || g->degree < 0) return NULL;
    if (f->degree < g->degree) return gf2m_poly_copy(f);
    gf2m_poly_t *rem = gf2m_poly_copy(f);
    if (!rem) return NULL;
    gf2m_t lc_inv = gf2m_inv(field, g->coeff[g->degree]);
    while (rem->degree >= g->degree && rem->degree >= 0) {
        int delta = rem->degree - g->degree;
        gf2m_t factor = gf2m_mul(field, rem->coeff[rem->degree], lc_inv);
        for (int i = 0; i <= g->degree; i++) {
            gf2m_t sub = gf2m_mul(field, g->coeff[i], factor);
            rem->coeff[i + delta] = gf2m_add(field, rem->coeff[i + delta], sub);
        }
        while (rem->degree >= 0 && rem->coeff[rem->degree] == 0)
            rem->degree--;
    }
    return rem;
}

/* Extended Euclidean Algorithm for polynomial GCD.
 * gcd(f,g) = gcd(g, f mod g), gcd(f,0) = f (made monic).
 * Used in Patterson's algorithm for solving the key equation.
 * Complexity: O(deg_f * deg_g).
 * Reference: Knuth, TAOCP Vol.2, Algorithm 4.6.1E. */
gf2m_poly_t* gf2m_poly_gcd(const gf2m_field_t *field,
                            const gf2m_poly_t *f, const gf2m_poly_t *g) {
    if (!f || !g) return NULL;
    if (f->degree < 0) return gf2m_poly_copy(g);
    if (g->degree < 0) return gf2m_poly_copy(f);

    gf2m_poly_t *a = gf2m_poly_copy(f);
    gf2m_poly_t *b = gf2m_poly_copy(g);
    if (!a || !b) { gf2m_poly_free(a); gf2m_poly_free(b); return NULL; }

    if (a->degree < b->degree) {
        gf2m_poly_t *tmp = a; a = b; b = tmp;
    }

    while (b->degree >= 0) {
        gf2m_poly_t *r = gf2m_poly_mod(field, a, b);
        gf2m_poly_free(a);
        a = b;
        b = r;
    }

    /* Make monic */
    if (a->degree >= 0 && a->coeff[a->degree] != 1) {
        gf2m_t lc_inv = gf2m_inv(field, a->coeff[a->degree]);
        for (int i = 0; i <= a->degree; i++)
            a->coeff[i] = gf2m_mul(field, a->coeff[i], lc_inv);
    }

    gf2m_poly_free(b);
    return a;
}

/* Horner evaluation: f(x) for x in GF(2^m).
 * Complexity: O(deg(f)). */
gf2m_t gf2m_poly_eval(const gf2m_field_t *field,
                       const gf2m_poly_t *p, gf2m_t x) {
    if (!p || p->degree < 0) return 0;
    gf2m_t result = 0;
    for (int i = p->degree; i >= 0; i--)
        result = gf2m_add(field,
                  gf2m_mul(field, result, x),
                  p->coeff[i]);
    return result;
}

/* Formal derivative in characteristic 2.
 *
 * f'(x) = sum_{i>=1} i*c_i*x^{i-1} mod 2.
 * In char 2, i mod 2 = 0 for even i, = 1 for odd i.
 * So: f'(x) = sum_{i odd} c_i * x^{i-1}.
 *
 * Squarefreeness check for Goppa codes:
 *   gcd(g, g') = 1  iff  g has no repeated roots.
 *
 * Complexity: O(deg(f)).
 * Reference: Lidl & Niederreiter, Sec 1.4. */
gf2m_poly_t* gf2m_poly_derivative(const gf2m_field_t *field,
                                   const gf2m_poly_t *p) {
    (void)field;
    if (!p || p->degree <= 0)
        return gf2m_poly_alloc(-1);

    int d = p->degree - 1;
    gf2m_poly_t *deriv = gf2m_poly_alloc(d);
    if (!deriv) return NULL;

    for (int i = 0; i <= d; i++) {
        if ((i + 1) & 1)  /* i even => i+1 odd => keep coeff */
            deriv->coeff[i] = p->coeff[i + 1];
        else
            deriv->coeff[i] = 0;
    }

    while (deriv->degree >= 0 && deriv->coeff[deriv->degree] == 0)
        deriv->degree--;
    return deriv;
}

int gf2m_poly_is_zero(const gf2m_poly_t *p) {
    return (!p || p->degree < 0);
}

void gf2m_poly_print(const gf2m_poly_t *p, int m) {
    if (!p || p->degree < 0) { printf("0\n"); return; }
    int first = 1;
    for (int i = p->degree; i >= 0; i--) {
        if (p->coeff[i] == 0) continue;
        if (!first) printf(" + ");
        first = 0;
        if (i == 0 || p->coeff[i] != 1)
            printf("GF(2^%d)[0x%0*x]", m, (m+3)/4, p->coeff[i]);
        if (i > 0) printf("x");
        if (i > 1) printf("^%d", i);
    }
    if (first) printf("0");
    printf("\n");
}
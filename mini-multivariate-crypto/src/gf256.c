/*
 * gf256.c — GF(256) Finite Field Implementation
 *
 * GF(256) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)
 * This is the AES irreducible polynomial (0x11B).
 *
 * Operations are implemented via lookup tables (log/exp) for speed:
 *   - exp_table[i] = g^i for i = 0..254 (g = 0x03 primitive generator)
 *   - log_table[a] = i such that g^i = a for a ≠ 0
 *
 * L3: Mathematical structure of GF(256) as a finite field
 * L5: Efficient field arithmetic with precomputed tables
 *
 * Reference: AES FIPS 197 §4.2; Lidl & Niederreiter §2.3
 */

#include "gf256.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ── Precomputed Tables ─────────────────────────────────────── */

/* Primitive generator g = 0x03 (x+1 in polynomial representation) */
#define GF256_GENERATOR 0x03

static gf256 gf256_exp_table[510];  /* indices 0..509 for fast mul */
static gf256 gf256_log_table[256];
static int    gf256_tables_initialized = 0;

/* AES irreducible: x^8 + x^4 + x^3 + x + 1 = 0x11B (9 bits) */
static const uint16_t GF256_MOD = 0x11B;

/* Multiply two GF(256) elements using shift-and-add (slow, used for table init) */
static gf256 gf256_mul_raw(gf256 a, gf256 b) {
    uint16_t result = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) result ^= (uint16_t)a;
        uint8_t hi = (uint8_t)(a & 0x80);
        a = (uint8_t)(a << 1);
        if (hi) a ^= (uint8_t)(GF256_MOD & 0xFF);
        b >>= 1;
    }
    return (gf256)(result & 0xFF);
}

static void gf256_init_tables(void) {
    if (gf256_tables_initialized) return;
    gf256 x = 1;
    for (int i = 0; i < 255; i++) {
        gf256_exp_table[i] = x;
        gf256_log_table[x] = (gf256)i;
        x = gf256_mul_raw(x, GF256_GENERATOR);
    }
    /* g^255 = 1 */
    gf256_exp_table[255] = 1;
    /* Duplicate for fast access: indices 0..509 cover all sums */
    for (int i = 0; i < 255; i++) {
        gf256_exp_table[i + 255] = gf256_exp_table[i];
    }
    gf256_log_table[0] = 0; /* sentinel */
    gf256_tables_initialized = 1;
}

/* ── Core Field Operations (L3) ─────────────────────────────── */

gf256 gf256_add(gf256 a, gf256 b) {
    return (gf256)(a ^ b);
}

gf256 gf256_sub(gf256 a, gf256 b) {
    return (gf256)(a ^ b);
    /* In characteristic 2, addition = subtraction */
}

gf256 gf256_mul(gf256 a, gf256 b) {
    gf256_init_tables();
    if (a == 0 || b == 0) return 0;
    /* a * b = g^(log(a) + log(b)) mod 255 */
    uint16_t sum = (uint16_t)gf256_log_table[a] + (uint16_t)gf256_log_table[b];
    return gf256_exp_table[sum];
}

gf256 gf256_inv(gf256 a) {
    gf256_init_tables();
    /* a^(-1) = g^(255 - log(a)) */
    /* For a = 0, returns 0 (debatable but matches convention for MQ crypto) */
    return gf256_exp_table[255 - gf256_log_table[a]];
}

gf256 gf256_div(gf256 a, gf256 b) {
    /* a / b = a * b^(-1) */
    return gf256_mul(a, gf256_inv(b));
}

gf256 gf256_square(gf256 a) {
    /* In characteristic 2, squaring is GF(2)-linear:
     * (Σ a_i x^i)^2 = Σ a_i^2 x^{2i} = Σ a_i x^{2i} mod P(x) */
    gf256_init_tables();
    if (a == 0) return 0;
    uint16_t dbl = (uint16_t)gf256_log_table[a] << 1;
    return gf256_exp_table[dbl >= 255 ? dbl - 255 : dbl];
}

gf256 gf256_sqrt(gf256 a) {
    /* sqrt(a) = a^(2^(7)) since squaring is Frobenius automorphism
     * and (a^(2^7))^2 = a^(2^8) = a^(256) = a (Fermat's little theorem).
     * sqrt(a) = g^(log(a) * 128 mod 255) 
     * Since log table is in Z/255Z, multiply by 128 (2^7) mod 255 = 128. */
    gf256_init_tables();
    if (a == 0) return 0;
    /* sqrt(a) = a^(128) in GF(256) since 256 = 2^8, sqrt exists uniquely */
    uint16_t idx = ((uint16_t)gf256_log_table[a] * 128) % 255;
    return gf256_exp_table[idx];
}

gf256 gf256_pow(gf256 a, uint8_t n) {
    gf256_init_tables();
    if (a == 0) return (n == 0) ? 1 : 0;
    if (n == 0) return 1;
    uint16_t idx = ((uint16_t)gf256_log_table[a] * (uint16_t)n) % 255;
    return gf256_exp_table[idx];
}

gf256 gf256_trace(gf256 a) {
    /* Trace: Tr(a) = a + a^2 + a^(2^2) + ... + a^(2^7)
     * Linear map from GF(256) to GF(2). In characteristic 2, trace ∈ {0,1}. */
    gf256 t = a;
    gf256 acc = a;
    for (int i = 1; i < 8; i++) {
        t = gf256_square(t);
        acc ^= t;
    }
    return acc;
}

gf256 gf256_norm(gf256 a) {
    /* Norm: N(a) = a * a^2 * a^4 * ... * a^(2^7) = a^((2^8 - 1)/(2 - 1)) = a^255
     * By Fermat's little theorem, N(a) = 1 for all a ≠ 0.
     * For a = 0, N(0) = 0. */
    if (a == 0) return 0;
    gf256 p = a;
    gf256 acc = a;
    for (int i = 1; i < 8; i++) {
        p = gf256_square(p);
        acc = gf256_mul(acc, p);
    }
    return acc; /* = 1 for all nonzero a (Fermat) */
}

/* ── Vector Operations (L3) ────────────────────────────────── */

void gf256_vec_add(gf256* dst, const gf256* a, const gf256* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        dst[i] = gf256_add(a[i], b[i]);
    }
}

void gf256_vec_scalar_mul(gf256* dst, const gf256* src, gf256 scalar, size_t n) {
    for (size_t i = 0; i < n; i++) {
        dst[i] = gf256_mul(src[i], scalar);
    }
}

gf256 gf256_vec_dot(const gf256* a, const gf256* b, size_t n) {
    gf256 result = 0;
    for (size_t i = 0; i < n; i++) {
        result ^= gf256_mul(a[i], b[i]);
    }
    return result;
}

void gf256_linear_comb(gf256* dst, const gf256* coeffs,
                       const gf256** vectors, size_t n_vecs, size_t dim) {
    memset(dst, 0, dim * sizeof(gf256));
    for (size_t k = 0; k < n_vecs; k++) {
        for (size_t i = 0; i < dim; i++) {
            dst[i] ^= gf256_mul(coeffs[k], vectors[k][i]);
        }
    }
}

/* ── Matrix Operations (L3) ────────────────────────────────── */

gf256_matrix* gf256_matrix_alloc(size_t rows, size_t cols) {
    gf256_matrix* m = (gf256_matrix*)malloc(sizeof(gf256_matrix));
    if (!m) return NULL;
    m->data = (gf256*)calloc(rows * cols, sizeof(gf256));
    if (!m->data) { free(m); return NULL; }
    m->rows = rows;
    m->cols = cols;
    return m;
}

void gf256_matrix_free(gf256_matrix* m) {
    if (!m) return;
    free(m->data);
    free(m);
}

gf256_matrix* gf256_matrix_mul(const gf256_matrix* a, const gf256_matrix* b) {
    if (!a || !b || a->cols != b->rows) return NULL;
    gf256_matrix* c = gf256_matrix_alloc(a->rows, b->cols);
    if (!c) return NULL;
    for (size_t i = 0; i < a->rows; i++) {
        for (size_t k = 0; k < a->cols; k++) {
            if (a->data[i * a->cols + k] == 0) continue;
            gf256 aik = a->data[i * a->cols + k];
            for (size_t j = 0; j < b->cols; j++) {
                c->data[i * c->cols + j] ^= gf256_mul(aik, b->data[k * b->cols + j]);
            }
        }
    }
    return c;
}

void gf256_mat_vec_mul(gf256* y, const gf256_matrix* a, const gf256* x) {
    for (size_t i = 0; i < a->rows; i++) {
        gf256 acc = 0;
        for (size_t j = 0; j < a->cols; j++) {
            acc ^= gf256_mul(a->data[i * a->cols + j], x[j]);
        }
        y[i] = acc;
    }
}

/* Gaussian elimination over GF(256). Matrix a is m×n, vector b is length m.
 * Returns the rank of the matrix. Modifies a and b in place. */
size_t gf256_gaussian_elim(gf256_matrix* a, gf256* b, size_t m, size_t n) {
    if (!a || !b || m == 0 || n == 0) return 0;
    size_t row = 0;
    for (size_t col = 0; col < n && row < m; col++) {
        /* Find pivot */
        size_t pivot = row;
        while (pivot < m && a->data[pivot * a->cols + col] == 0) {
            pivot++;
        }
        if (pivot == m) continue; /* no pivot in this column */
        /* Swap rows */
        if (pivot != row) {
            for (size_t j = 0; j < n; j++) {
                gf256 tmp = a->data[row * a->cols + j];
                a->data[row * a->cols + j] = a->data[pivot * a->cols + j];
                a->data[pivot * a->cols + j] = tmp;
            }
            gf256 tmp_b = b[row];
            b[row] = b[pivot];
            b[pivot] = tmp_b;
        }
        /* Normalize pivot row */
        gf256 inv_pivot = gf256_inv(a->data[row * a->cols + col]);
        a->data[row * a->cols + col] = 1;
        b[row] = gf256_mul(b[row], inv_pivot);
        for (size_t j = col + 1; j < n; j++) {
            a->data[row * a->cols + j] = gf256_mul(a->data[row * a->cols + j], inv_pivot);
        }
        /* Eliminate other rows */
        for (size_t i = 0; i < m; i++) {
            if (i == row) continue;
            gf256 factor = a->data[i * a->cols + col];
            if (factor == 0) continue;
            a->data[i * a->cols + col] = 0;
            b[i] ^= gf256_mul(factor, b[row]);
            for (size_t j = col + 1; j < n; j++) {
                a->data[i * a->cols + j] ^= gf256_mul(factor, a->data[row * a->cols + j]);
            }
        }
        row++;
    }
    return row;
}

gf256_matrix* gf256_matrix_inv(const gf256_matrix* m) {
    if (!m || m->rows != m->cols) return NULL;
    size_t n = m->rows;
    /* Augmented matrix [M | I] */
    gf256* aug = (gf256*)calloc(n * (2 * n), sizeof(gf256));
    if (!aug) return NULL;
    /* Initialize: left half = M, right half = I */
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            aug[i * (2 * n) + j] = m->data[i * n + j];
        }
        aug[i * (2 * n) + n + i] = 1;
    }
    /* Gaussian elimination on augmented matrix */
    for (size_t col = 0; col < n; col++) {
        /* Find pivot */
        size_t pivot = col;
        while (pivot < n && aug[pivot * (2 * n) + col] == 0) pivot++;
        if (pivot == n) { free(aug); return NULL; } /* singular */
        /* Swap */
        if (pivot != col) {
            for (size_t j = 0; j < 2 * n; j++) {
                gf256 tmp = aug[col * (2 * n) + j];
                aug[col * (2 * n) + j] = aug[pivot * (2 * n) + j];
                aug[pivot * (2 * n) + j] = tmp;
            }
        }
        /* Normalize */
        gf256 inv_pivot = gf256_inv(aug[col * (2 * n) + col]);
        for (size_t j = 0; j < 2 * n; j++) {
            aug[col * (2 * n) + j] = gf256_mul(aug[col * (2 * n) + j], inv_pivot);
        }
        /* Eliminate */
        for (size_t i = 0; i < n; i++) {
            if (i == col) continue;
            gf256 factor = aug[i * (2 * n) + col];
            if (factor == 0) continue;
            for (size_t j = 0; j < 2 * n; j++) {
                aug[i * (2 * n) + j] ^= gf256_mul(factor, aug[col * (2 * n) + j]);
            }
        }
    }
    /* Extract right half */
    gf256_matrix* result = gf256_matrix_alloc(n, n);
    if (!result) { free(aug); return NULL; }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            result->data[i * n + j] = aug[i * (2 * n) + n + j];
        }
    }
    free(aug);
    return result;
}

gf256 gf256_matrix_det(const gf256_matrix* m) {
    if (!m || m->rows != m->cols) return 0;
    size_t n = m->rows;
    /* Copy matrix and do Gaussian elimination without column swaps,
     * tracking determinant = product of pivots * (-1)^swaps.
     * In characteristic 2, (-1) = 1, so det = product of pivots. */
    gf256* copy = (gf256*)malloc(n * n * sizeof(gf256));
    if (!copy) return 0;
    memcpy(copy, m->data, n * n * sizeof(gf256));
    gf256 det = 1;
    for (size_t col = 0; col < n; col++) {
        size_t pivot = col;
        while (pivot < n && copy[pivot * n + col] == 0) pivot++;
        if (pivot == n) { free(copy); return 0; } /* singular */
        if (pivot != col) {
            /* Swap rows: det unchanged in char 2 */
            for (size_t j = 0; j < n; j++) {
                gf256 tmp = copy[col * n + j];
                copy[col * n + j] = copy[pivot * n + j];
                copy[pivot * n + j] = tmp;
            }
        }
        det = gf256_mul(det, copy[col * n + col]);
        gf256 inv = gf256_inv(copy[col * n + col]);
        /* Normalize and eliminate */
        for (size_t i = col + 1; i < n; i++) {
            gf256 factor = gf256_mul(copy[i * n + col], inv);
            if (factor == 0) continue;
            for (size_t j = col; j < n; j++) {
                copy[i * n + j] ^= gf256_mul(factor, copy[col * n + j]);
            }
        }
    }
    free(copy);
    return det;
}

gf256_matrix* gf256_matrix_transpose(const gf256_matrix* m) {
    if (!m) return NULL;
    gf256_matrix* t = gf256_matrix_alloc(m->cols, m->rows);
    if (!t) return NULL;
    for (size_t i = 0; i < m->rows; i++) {
        for (size_t j = 0; j < m->cols; j++) {
            t->data[j * t->cols + i] = m->data[i * m->cols + j];
        }
    }
    return t;
}

/* ── Univariate Polynomial over GF(256) (L3) ──────────────── */

gf256_poly* gf256_poly_alloc(size_t degree) {
    gf256_poly* p = (gf256_poly*)malloc(sizeof(gf256_poly));
    if (!p) return NULL;
    p->coeffs = (gf256*)calloc(degree + 1, sizeof(gf256));
    if (!p->coeffs) { free(p); return NULL; }
    p->degree = degree;
    return p;
}

void gf256_poly_free(gf256_poly* p) {
    if (!p) return;
    free(p->coeffs);
    free(p);
}

gf256 gf256_poly_eval(const gf256_poly* p, gf256 x) {
    if (!p) return 0;
    /* Horner's method */
    gf256 result = 0;
    for (int i = (int)p->degree; i >= 0; i--) {
        result = gf256_add(gf256_mul(result, x), p->coeffs[i]);
    }
    return result;
}

void gf256_poly_add(gf256_poly* dst, const gf256_poly* a, const gf256_poly* b) {
    size_t max_deg = (a->degree > b->degree) ? a->degree : b->degree;
    for (size_t i = 0; i <= max_deg; i++) {
        gf256 ca = (i <= a->degree) ? a->coeffs[i] : 0;
        gf256 cb = (i <= b->degree) ? b->coeffs[i] : 0;
        if (i <= dst->degree) dst->coeffs[i] = gf256_add(ca, cb);
    }
}

void gf256_poly_mul(gf256_poly* dst, const gf256_poly* a, const gf256_poly* b) {
    size_t deg = a->degree + b->degree;
    if (deg > dst->degree) return; /* destination too small */
    memset(dst->coeffs, 0, (dst->degree + 1) * sizeof(gf256));
    for (size_t i = 0; i <= a->degree; i++) {
        if (a->coeffs[i] == 0) continue;
        for (size_t j = 0; j <= b->degree; j++) {
            if (b->coeffs[j] == 0) continue;
            dst->coeffs[i + j] ^= gf256_mul(a->coeffs[i], b->coeffs[j]);
        }
    }
    dst->degree = deg;
}

void gf256_poly_div(gf256_poly* q, gf256_poly* r,
                    const gf256_poly* a, const gf256_poly* b) {
    /* Polynomial long division */
    if (q) {
        memset(q->coeffs, 0, (q->degree + 1) * sizeof(gf256));
    }
    /* Copy a into r */
    if (r) {
        memset(r->coeffs, 0, (r->degree + 1) * sizeof(gf256));
        for (size_t i = 0; i <= a->degree && i <= r->degree; i++) {
            r->coeffs[i] = a->coeffs[i];
        }
        r->degree = a->degree;
    }
    if (b->degree == 0 && b->coeffs[0] == 0) return; /* division by zero */
    if (a->degree < b->degree) return; /* q = 0, r = a */

    /* Use temporary storage for division */
    gf256* tmp_r = (gf256*)malloc((a->degree + 1) * sizeof(gf256));
    memcpy(tmp_r, a->coeffs, (a->degree + 1) * sizeof(gf256));
    int r_deg = (int)a->degree;
    gf256* tmp_q = (gf256*)calloc(a->degree - b->degree + 1, sizeof(gf256));
    gf256 inv_lead_b = gf256_inv(b->coeffs[b->degree]);

    while (r_deg >= (int)b->degree) {
        int diff = r_deg - (int)b->degree;
        gf256 factor = gf256_mul(tmp_r[r_deg], inv_lead_b);
        tmp_q[diff] = factor;
        for (size_t j = 0; j <= b->degree; j++) {
            tmp_r[diff + j] ^= gf256_mul(factor, b->coeffs[j]);
        }
        while (r_deg >= 0 && tmp_r[r_deg] == 0) r_deg--;
    }

    if (q) {
        for (int i = 0; i <= (int)(a->degree - b->degree); i++) {
            if (i <= (int)q->degree) q->coeffs[i] = tmp_q[i];
        }
        q->degree = a->degree - b->degree;
    }
    if (r) {
        if (r_deg >= 0) {
            for (int i = 0; i <= r_deg && (size_t)i <= r->degree; i++) {
                r->coeffs[i] = tmp_r[i];
            }
            r->degree = (size_t)r_deg;
        } else {
            /* Remainder is zero — but r was initialized from a; clear it */
            memset(r->coeffs, 0, (r->degree + 1) * sizeof(gf256));
            r->degree = 0;
        }
    }
    free(tmp_r);
    free(tmp_q);
}

gf256_poly* gf256_poly_gcd(const gf256_poly* a, const gf256_poly* b) {
    /* Euclidean algorithm */
    size_t max_deg = (a->degree > b->degree) ? a->degree : b->degree;
    gf256_poly* r0 = gf256_poly_alloc(max_deg);
    gf256_poly* r1 = gf256_poly_alloc(max_deg);
    gf256_poly* q  = gf256_poly_alloc(max_deg);
    gf256_poly* r2 = gf256_poly_alloc(max_deg);

    /* r0 = a, r1 = b */
    size_t d0 = a->degree, d1 = b->degree;
    for (size_t i = 0; i <= d0 && i <= r0->degree; i++) r0->coeffs[i] = a->coeffs[i];
    for (size_t i = 0; i <= d1 && i <= r1->degree; i++) r1->coeffs[i] = b->coeffs[i];
    r0->degree = d0; r1->degree = d1;

    while (r1->degree > 0 || r1->coeffs[0] != 0) {
        gf256_poly_div(q, r2, r0, r1);
        gf256_poly* tmp = r0; r0 = r1; r1 = r2; r2 = tmp;
    }

    /* Make monic */
    if (r0->degree > 0 || r0->coeffs[0] != 0) {
        gf256 inv = gf256_inv(r0->coeffs[r0->degree]);
        for (size_t i = 0; i <= r0->degree; i++) {
            r0->coeffs[i] = gf256_mul(r0->coeffs[i], inv);
        }
    }

    gf256_poly* result = gf256_poly_alloc(r0->degree);
    for (size_t i = 0; i <= r0->degree && i <= result->degree; i++)
        result->coeffs[i] = r0->coeffs[i];
    result->degree = r0->degree;

    gf256_poly_free(q);
    gf256_poly_free(r1);
    gf256_poly_free(r2);
    gf256_poly_free(r0);
    return result;
}

/* ── Utility (L3) ──────────────────────────────────────────── */

void gf256_from_u32(gf256 out[4], uint32_t val) {
    out[0] = (gf256)(val & 0xFF);
    out[1] = (gf256)((val >> 8) & 0xFF);
    out[2] = (gf256)((val >> 16) & 0xFF);
    out[3] = (gf256)((val >> 24) & 0xFF);
}

int gf256_is_zero(gf256 a) {
    return a == 0;
}

int gf256_is_one(gf256 a) {
    return a == 1;
}

void gf256_print(gf256 a) {
    printf("%02x", a);
}

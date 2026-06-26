/*
 * multivariate_poly.c — Multivariate Polynomial Operations over GF(256)
 *
 * Implements the core data structures and algorithms for multivariate
 * quadratic (MQ) polynomials, polynomial maps, affine transformations,
 * and composition operations. These are the building blocks of all
 * multivariate cryptosystems.
 *
 * L3: Mathematical structure — polynomials as (Q, L, c) triple
 * L5: Composition algorithms for constructing public keys
 *
 * Reference: Ding, Gower & Schmidt (2006) §2.2-2.4
 */

#include "multivariate_poly.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ── Simple PRNG (LFSR-based, for educational reproducibility) ── */

static uint32_t mq_prng_state = 0xDEADBEEF;

static gf256 mq_prng_rand_gf256(void) {
    /* 32-bit LFSR: taps at 32, 22, 2, 1 */
    uint32_t feedback = ((mq_prng_state >> 31) ^ (mq_prng_state >> 21)
                         ^ (mq_prng_state >> 1) ^ mq_prng_state) & 1;
    mq_prng_state = (mq_prng_state << 1) | feedback;
    /* Mix to get good byte distribution */
    uint32_t val = mq_prng_state;
    val ^= val >> 11;
    val ^= val << 7;
    val ^= val >> 16;
    return (gf256)(val & 0xFF);
}

static void mq_prng_rand_bytes(gf256* buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] = mq_prng_rand_gf256();
}

/* ── MQ Polynomial Operations (L3) ─────────────────────────── */

mq_poly_t* mq_poly_alloc(size_t n_vars) {
    mq_poly_t* p = (mq_poly_t*)malloc(sizeof(mq_poly_t));
    if (!p) return NULL;
    p->n_vars = n_vars;
    p->linear = (gf256*)calloc(n_vars, sizeof(gf256));
    /* Upper-triangular quadratic: n*(n+1)/2 entries */
    size_t q_size = (n_vars * (n_vars + 1)) / 2;
    p->quadratic = (gf256*)calloc(q_size > 0 ? q_size : 1, sizeof(gf256));
    p->constant = 0;
    if ((n_vars > 0 && !p->linear) || !p->quadratic) {
        free(p->linear);
        free(p->quadratic);
        free(p);
        return NULL;
    }
    return p;
}

void mq_poly_free(mq_poly_t* p) {
    if (!p) return;
    free(p->linear);
    free(p->quadratic);
    free(p);
}

mq_poly_t* mq_poly_copy(const mq_poly_t* src) {
    if (!src) return NULL;
    mq_poly_t* dst = mq_poly_alloc(src->n_vars);
    if (!dst) return NULL;
    memcpy(dst->linear, src->linear, src->n_vars * sizeof(gf256));
    size_t q_size = (src->n_vars * (src->n_vars + 1)) / 2;
    memcpy(dst->quadratic, src->quadratic, q_size * sizeof(gf256));
    dst->constant = src->constant;
    return dst;
}

/* Index into upper-triangular (i ≤ j): pos = i*n + j - i*(i+1)/2 */
static inline size_t ut_idx(size_t i, size_t j, size_t n) {
    return i * n + j - (i * (i + 1)) / 2;
}

gf256 mq_poly_eval(const mq_poly_t* p, const gf256* x) {
    if (!p || !x) return 0;
    gf256 result = p->constant;
    size_t n = p->n_vars;
    /* Linear terms */
    for (size_t i = 0; i < n; i++) {
        if (p->linear[i] != 0) {
            result ^= gf256_mul(p->linear[i], x[i]);
        }
    }
    /* Quadratic terms: x_i * x_j for i ≤ j */
    for (size_t i = 0; i < n; i++) {
        if (x[i] == 0) continue;
        for (size_t j = i; j < n; j++) {
            gf256 q = p->quadratic[ut_idx(i, j, n)];
            if (q == 0) continue;
            gf256 prod = gf256_mul(x[i], x[j]);
            result ^= gf256_mul(q, prod);
        }
    }
    return result;
}

gf256 mq_poly_eval_mono(const mq_poly_t* p, const gf256* x) {
    /* Same as eval — the monomial form gives identical result */
    return mq_poly_eval(p, x);
}

void mq_poly_set_linear(mq_poly_t* p, size_t var, gf256 coeff) {
    if (!p || var >= p->n_vars) return;
    p->linear[var] = coeff;
}

void mq_poly_set_quadratic(mq_poly_t* p, size_t var_i, size_t var_j, gf256 coeff) {
    if (!p || var_i >= p->n_vars || var_j >= p->n_vars) return;
    size_t i = (var_i < var_j) ? var_i : var_j;
    size_t j = (var_i < var_j) ? var_j : var_i;
    p->quadratic[ut_idx(i, j, p->n_vars)] = coeff;
}

void mq_poly_set_constant(mq_poly_t* p, gf256 c) {
    if (!p) return;
    p->constant = c;
}

gf256 mq_poly_get_linear(const mq_poly_t* p, size_t var) {
    if (!p || var >= p->n_vars) return 0;
    return p->linear[var];
}

gf256 mq_poly_get_quadratic(const mq_poly_t* p, size_t var_i, size_t var_j) {
    if (!p || var_i >= p->n_vars || var_j >= p->n_vars) return 0;
    size_t i = (var_i < var_j) ? var_i : var_j;
    size_t j = (var_i < var_j) ? var_j : var_i;
    return p->quadratic[ut_idx(i, j, p->n_vars)];
}

gf256 mq_poly_get_constant(const mq_poly_t* p) {
    if (!p) return 0;
    return p->constant;
}

void mq_poly_add(mq_poly_t* p3, const mq_poly_t* p1, const mq_poly_t* p2) {
    if (!p3 || !p1 || !p2 || p3->n_vars != p1->n_vars || p1->n_vars != p2->n_vars) return;
    size_t n = p3->n_vars;
    size_t q_size = (n * (n + 1)) / 2;
    for (size_t i = 0; i < n; i++) p3->linear[i] = p1->linear[i] ^ p2->linear[i];
    for (size_t i = 0; i < q_size; i++) p3->quadratic[i] = p1->quadratic[i] ^ p2->quadratic[i];
    p3->constant = p1->constant ^ p2->constant;
}

void mq_poly_sub(mq_poly_t* p3, const mq_poly_t* p1, const mq_poly_t* p2) {
    /* In characteristic 2, subtraction = addition */
    mq_poly_add(p3, p1, p2);
}

void mq_poly_scalar_mul(mq_poly_t* p3, const mq_poly_t* p1, gf256 scalar) {
    if (!p3 || !p1 || p3->n_vars != p1->n_vars) return;
    size_t n = p3->n_vars;
    size_t q_size = (n * (n + 1)) / 2;
    for (size_t i = 0; i < n; i++)
        p3->linear[i] = gf256_mul(p1->linear[i], scalar);
    for (size_t i = 0; i < q_size; i++)
        p3->quadratic[i] = gf256_mul(p1->quadratic[i], scalar);
    p3->constant = gf256_mul(p1->constant, scalar);
}

/* ── Polynomial Maps (L2, L3) ──────────────────────────────── */

mq_map_t* mq_map_alloc(size_t m, size_t n) {
    mq_map_t* map = (mq_map_t*)malloc(sizeof(mq_map_t));
    if (!map) return NULL;
    map->m = m;
    map->n = n;
    map->polys = (mq_poly_t**)malloc(m * sizeof(mq_poly_t*));
    if (!map->polys) { free(map); return NULL; }
    for (size_t i = 0; i < m; i++) {
        map->polys[i] = mq_poly_alloc(n);
        if (!map->polys[i]) {
            for (size_t j = 0; j < i; j++) mq_poly_free(map->polys[j]);
            free(map->polys);
            free(map);
            return NULL;
        }
    }
    return map;
}

void mq_map_free(mq_map_t* map) {
    if (!map) return;
    for (size_t i = 0; i < map->m; i++) mq_poly_free(map->polys[i]);
    free(map->polys);
    free(map);
}

mq_map_t* mq_map_copy(const mq_map_t* src) {
    if (!src) return NULL;
    mq_map_t* dst = mq_map_alloc(src->m, src->n);
    if (!dst) return NULL;
    for (size_t i = 0; i < src->m; i++) {
        mq_poly_free(dst->polys[i]);
        dst->polys[i] = mq_poly_copy(src->polys[i]);
    }
    return dst;
}

void mq_map_eval(gf256* y, const mq_map_t* F, const gf256* x) {
    for (size_t i = 0; i < F->m; i++) {
        y[i] = mq_poly_eval(F->polys[i], x);
    }
}

/* ── Affine Transformations (L2, L5) ───────────────────────── */

affine_transform_t* affine_alloc(size_t dim) {
    affine_transform_t* S = (affine_transform_t*)malloc(sizeof(affine_transform_t));
    if (!S) return NULL;
    S->A = gf256_matrix_alloc(dim, dim);
    S->b = (gf256*)calloc(dim, sizeof(gf256));
    S->dim = dim;
    if (!S->A || !S->b) {
        gf256_matrix_free(S->A);
        free(S->b);
        free(S);
        return NULL;
    }
    return S;
}

void affine_free(affine_transform_t* S) {
    if (!S) return;
    gf256_matrix_free(S->A);
    free(S->b);
    free(S);
}

void affine_apply(gf256* y, const affine_transform_t* S, const gf256* x) {
    /* y = A*x + b */
    gf256_mat_vec_mul(y, S->A, x);
    for (size_t i = 0; i < S->dim; i++) {
        y[i] ^= S->b[i];
    }
}

void affine_inv_apply(gf256* y, const affine_transform_t* S, const gf256* x) {
    /* y = A^{-1} * (x - b) = A^{-1} * (x + b) in char 2 */
    gf256* temp = (gf256*)malloc(S->dim * sizeof(gf256));
    if (!temp) return;
    for (size_t i = 0; i < S->dim; i++) {
        temp[i] = x[i] ^ S->b[i];
    }
    gf256_matrix* A_inv = gf256_matrix_inv(S->A);
    if (A_inv) {
        gf256_mat_vec_mul(y, A_inv, temp);
        gf256_matrix_free(A_inv);
    } else {
        memcpy(y, temp, S->dim * sizeof(gf256));
    }
    free(temp);
}

/* ── Polynomial Composition (L3, L5) ──────────────────────── */

/* Compose polynomial p with affine transformation S on variables:
 * q(x) = p(S(x)) = p(A*x + b)
 *
 * The result is another quadratic polynomial because:
 *   p(y) = y^T Q y + L^T y + c
 *   y = A*x + b
 *   → p(A*x+b) = (Ax+b)^T Q (Ax+b) + L^T (Ax+b) + c
 *   = x^T (A^T Q A) x + (2b^T Q A + L^T A) x + (b^T Q b + L^T b + c)
 * In char 2: x^T A^T Q A x + (L^T A) x + (b^T Q b + L^T b + c)
 * (2b^T Q A = 0 in char 2)
 */
static mq_poly_t* compose_poly_affine(const mq_poly_t* p, const affine_transform_t* S) {
    size_t n = S->dim;
    mq_poly_t* q = mq_poly_alloc(n);
    if (!q) return NULL;

    /* Compute new linear coefficients: L_q = L^T * A + cross terms from Q.
     * From original quadratic Q[i][j] * (Ax+b)_i * (Ax+b)_j:
     *   Linear contribution = Q[i][j] * (A[i][k]*b_j + A[j][k]*b_i) * x_k (for i<j)
     *   (For i=j in char 2: A[i][k]*b_i + A[i][k]*b_i = 0, so only off-diagonal Q contributes) */
    for (size_t k = 0; k < n; k++) {
        gf256 acc = 0;
        /* Contribution from original linear coefficients: L^T * A */
        for (size_t j = 0; j < n; j++) {
            acc ^= gf256_mul(p->linear[j], S->A->data[j * S->A->cols + k]);
        }
        /* Contribution from original off-diagonal quadratic to linear */
        for (size_t i = 0; i < n; i++) {
            for (size_t j = i + 1; j < n; j++) {
                gf256 qp = p->quadratic[ut_idx(i, j, n)];
                if (qp == 0) continue;
                /* Q[i][j] * (A[i][k]*b_j + A[j][k]*b_i) */
                gf256 term = gf256_mul(S->A->data[i * S->A->cols + k], S->b[j]);
                term ^= gf256_mul(S->A->data[j * S->A->cols + k], S->b[i]);
                acc ^= gf256_mul(qp, term);
            }
        }
        q->linear[k] = acc;
    }

    /* Compute new quadratic: Q_q[i1][i2] for i1≤i2.
     * From Q[j1][j2] with j1≤j2 (UT storage):
     *   For j1=j2: contributes Q[j1][j1] * A[j1][i1] * A[j1][i2]
     *   For j1<j2: contributes Q[j1][j2] * (A[j1][i1]*A[j2][i2] + A[j1][i2]*A[j2][i1])
     * Note: for i1=i2, the two terms in the sum are equal →
     *   Q[j1][j2] * (2*A[j1][i]*A[j2][i]) = 0 in char 2.
     *   But mathematically it should be A[j1][i]*A[j2][i] (single term).
     *   In (Ax+b)[j1]*(Ax+b)[j2], the x_i^2 coefficient is A[j1][i]*A[j2][i],
     *   NOT A[j1][i]*A[j2][i] + A[j2][i]*A[j1][i].
     * So: for i1=i2 (diagonal output), use SINGLE term A[j1][i]*A[j2][i] (j1<j2).
     *     for i1<i2 (off-diagonal output), use BOTH terms. */
    for (size_t i1 = 0; i1 < n; i1++) {
        for (size_t i2 = i1; i2 < n; i2++) {
            gf256 acc = 0;
            /* Diagonal original Q terms: Q[j][j] * A[j][i1] * A[j][i2] */
            for (size_t j = 0; j < n; j++) {
                gf256 qjj = p->quadratic[ut_idx(j, j, n)];
                if (qjj == 0) continue;
                gf256 aj1 = S->A->data[j * S->A->cols + i1];
                gf256 aj2 = S->A->data[j * S->A->cols + i2];
                if (aj1 == 0 || aj2 == 0) continue;
                acc ^= gf256_mul(gf256_mul(qjj, aj1), aj2);
            }
            /* Off-diagonal original Q terms: Q[j1][j2] for j1<j2 */
            for (size_t j1 = 0; j1 < n; j1++) {
                for (size_t j2 = j1 + 1; j2 < n; j2++) {
                    gf256 qp = p->quadratic[ut_idx(j1, j2, n)];
                    if (qp == 0) continue;
                    gf256 a_j1_i1 = S->A->data[j1 * S->A->cols + i1];
                    gf256 a_j2_i2 = S->A->data[j2 * S->A->cols + i2];
                    /* term1 = Q[j1][j2] * A[j1][i1] * A[j2][i2] */
                    if (a_j1_i1 != 0 && a_j2_i2 != 0) {
                        acc ^= gf256_mul(gf256_mul(qp, a_j1_i1), a_j2_i2);
                    }
                    if (i1 < i2) {
                        /* Off-diagonal output: also need Q[j1][j2] * A[j1][i2] * A[j2][i1] */
                        gf256 a_j1_i2 = S->A->data[j1 * S->A->cols + i2];
                        gf256 a_j2_i1 = S->A->data[j2 * S->A->cols + i1];
                        if (a_j1_i2 != 0 && a_j2_i1 != 0) {
                            acc ^= gf256_mul(gf256_mul(qp, a_j1_i2), a_j2_i1);
                        }
                    }
                }
            }
            q->quadratic[ut_idx(i1, i2, n)] = acc;
        }
    }

    /* Compute new constant: c_q = b^T Q b + L^T b + c.
     * In UT representation: b^T Q b = Σ_{i≤j} Q_{i,j} * b_i * b_j.
     * Both diagonal (i=j) and off-diagonal (i<j) terms contribute. */
    gf256 new_const = p->constant;
    for (size_t j = 0; j < n; j++) {
        new_const ^= gf256_mul(p->linear[j], S->b[j]);
    }
    for (size_t j1 = 0; j1 < n; j1++) {
        if (S->b[j1] == 0) continue;
        for (size_t j2 = j1; j2 < n; j2++) {
            gf256 qp = p->quadratic[ut_idx(j1, j2, n)];
            if (qp == 0) continue;
            new_const ^= gf256_mul(gf256_mul(qp, S->b[j1]), S->b[j2]);
        }
    }
    q->constant = new_const;
    return q;
}

mq_map_t* mq_map_compose_affine(const mq_map_t* F, const affine_transform_t* S) {
    if (!F || !S || F->n != S->dim) return NULL;
    mq_map_t* G = mq_map_alloc(F->m, S->dim);
    if (!G) return NULL;
    for (size_t i = 0; i < F->m; i++) {
        mq_poly_t* composed = compose_poly_affine(F->polys[i], S);
        if (!composed) {
            mq_map_free(G);
            return NULL;
        }
        mq_poly_free(G->polys[i]);
        G->polys[i] = composed;
    }
    return G;
}

/* Compose affine T on output: G = T ∘ F.
 * G_i(x) = Σ_j C_{i,j} * F_j(x) + d_i
 * Since each F_j is quadratic, G_i is also quadratic.
 * G_i(x) = Σ_j C_{i,j} * (x^T Q_j x + L_j^T x + c_j)
 *        = x^T (Σ_j C_{i,j} Q_j) x + (Σ_j C_{i,j} L_j)^T x + C_{i,·}·c + d_i
 */
mq_map_t* mq_map_affine_compose(const affine_transform_t* T, const mq_map_t* F) {
    if (!T || !F || F->m != T->dim) return NULL;
    mq_map_t* G = mq_map_alloc(T->dim, F->n);
    if (!G) return NULL;

    size_t n = F->n;
    size_t m_in = F->m;
    size_t q_size = (n * (n + 1)) / 2;

    for (size_t i = 0; i < T->dim; i++) {
        mq_poly_t* gi = G->polys[i];
        /* gi = Σ_j T->A[i][j] * F_j + T->b[i] */
        /* Build up linear, quadratic, constant from linear combination */
        for (size_t j = 0; j < m_in; j++) {
            gf256 coeff = T->A->data[i * T->A->cols + j];
            if (coeff == 0) continue;
            mq_poly_t* fj = F->polys[j];
            /* linear */
            for (size_t k = 0; k < n; k++) {
                gi->linear[k] ^= gf256_mul(coeff, fj->linear[k]);
            }
            /* quadratic */
            for (size_t k = 0; k < q_size; k++) {
                gi->quadratic[k] ^= gf256_mul(coeff, fj->quadratic[k]);
            }
            /* constant */
            gi->constant ^= gf256_mul(coeff, fj->constant);
        }
        gi->constant ^= T->b[i];
    }
    return G;
}

mq_map_t* mq_map_full_compose(const affine_transform_t* T,
                               const mq_map_t* F,
                               const affine_transform_t* S) {
    /* P = T ∘ F ∘ S */
    mq_map_t* F_compose_S = mq_map_compose_affine(F, S);
    if (!F_compose_S) return NULL;
    mq_map_t* result = mq_map_affine_compose(T, F_compose_S);
    mq_map_free(F_compose_S);
    return result;
}

/* ── Random Generation (L5) ────────────────────────────────── */

void mq_poly_random(mq_poly_t* p) {
    if (!p) return;
    size_t n = p->n_vars;
    /* Make about 30% of coefficients nonzero */
    for (size_t i = 0; i < n; i++) {
        gf256 r = mq_prng_rand_gf256();
        p->linear[i] = (r & 0x30) ? 0 : mq_prng_rand_gf256();
        if (p->linear[i] == 0) p->linear[i] = (gf256)(r | 1); /* ensure some nonzero */
    }
    size_t q_size = (n * (n + 1)) / 2;
    for (size_t k = 0; k < q_size; k++) {
        gf256 r = mq_prng_rand_gf256();
        p->quadratic[k] = ((r & 0x07) == 0) ? mq_prng_rand_gf256() : 0;
    }
    p->constant = mq_prng_rand_gf256();
}

void mq_map_random(mq_map_t* map) {
    if (!map) return;
    for (size_t i = 0; i < map->m; i++) {
        mq_poly_random(map->polys[i]);
    }
}

void affine_random_invertible(affine_transform_t* S) {
    if (!S) return;
    /* Generate a random invertible matrix using a variant of random LU */
    size_t n = S->dim;
    /* Start with identity */
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            S->A->data[i * n + j] = (i == j) ? 1 : 0;
        }
    }
    /* Apply random elementary row operations */
    for (size_t round = 0; round < n * 3; round++) {
        size_t i = (size_t)mq_prng_rand_gf256() % n;
        size_t j_ = (size_t)mq_prng_rand_gf256() % n;
        if (i == j_) continue;
        gf256 factor = mq_prng_rand_gf256();
        if (factor == 0) factor = 1;
        /* Row i += factor * row j */
        for (size_t k = 0; k < n; k++) {
            S->A->data[i * n + k] ^= gf256_mul(factor, S->A->data[j_ * n + k]);
        }
    }
    /* Generate random translation b */
    mq_prng_rand_bytes(S->b, n);
}

/* ── Utility (L3) ──────────────────────────────────────────── */

int mq_poly_degree(const mq_poly_t* p) {
    if (!p) return -1;
    /* Check quadratic terms */
    size_t n = p->n_vars;
    size_t q_size = (n * (n + 1)) / 2;
    for (size_t k = 0; k < q_size; k++) {
        if (p->quadratic[k] != 0) return 2;
    }
    /* Check linear terms */
    for (size_t i = 0; i < n; i++) {
        if (p->linear[i] != 0) return 1;
    }
    return 0; /* constant */
}

int mq_poly_is_homogeneous(const mq_poly_t* p) {
    if (!p) return 0;
    /* No linear or constant terms */
    if (p->constant != 0) return 0;
    for (size_t i = 0; i < p->n_vars; i++) {
        if (p->linear[i] != 0) return 0;
    }
    return 1;
}

void mq_poly_print(const mq_poly_t* p) {
    if (!p) { printf("NULL\n"); return; }
    int first = 1;
    size_t n = p->n_vars;
    /* Quadratic terms */
    for (size_t i = 0; i < n; i++) {
        for (size_t j = i; j < n; j++) {
            gf256 c = p->quadratic[ut_idx(i, j, n)];
            if (c == 0) continue;
            if (!first) printf(" + ");
            printf("%02x*x%zu*x%zu", c, i, j);
            first = 0;
        }
    }
    /* Linear terms */
    for (size_t i = 0; i < n; i++) {
        if (p->linear[i] == 0) continue;
        if (!first) printf(" + ");
        printf("%02x*x%zu", p->linear[i], i);
        first = 0;
    }
    /* Constant */
    if (p->constant != 0 || first) {
        if (!first) printf(" + ");
        printf("%02x", p->constant);
    }
    printf("\n");
}

void mq_map_print(const mq_map_t* map) {
    if (!map) { printf("NULL map\n"); return; }
    printf("Map F: GF(256)^%zu → GF(256)^%zu\n", map->n, map->m);
    for (size_t i = 0; i < map->m; i++) {
        printf("  f_%zu(x) = ", i);
        mq_poly_print(map->polys[i]);
    }
}

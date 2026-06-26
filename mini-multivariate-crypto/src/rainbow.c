/*
 * rainbow.c — Rainbow Multivariate Signature Scheme
 *
 * Implements Rainbow key generation, signing, verification,
 * and a simulation of the Beullens rank attack that broke Rainbow.
 *
 * Rainbow (Ding-Schmidt, PKC 2005) extends UOV with multiple layers.
 * Each layer treats all previous layers' variables as vinegar.
 *
 * L2: Layered trapdoor construction
 * L5: KeyGen, Sign (layered inversion), Verify
 * L8: Beullens rank attack simulation
 *
 * Reference: Ding & Schmidt (PKC 2005)
 *            Beullens (Crypto 2021) "Breaking Rainbow Takes a Weekend on a Laptop"
 */

#include "rainbow.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

/* ── PRNG (L5) ─────────────────────────────────────────────── */

static uint32_t rb_prng_state = 0xCAFEF00D;

static gf256 rb_prng_rand_gf256(void) {
    uint32_t feedback = ((rb_prng_state >> 31) ^ (rb_prng_state >> 21)
                         ^ (rb_prng_state >> 1) ^ rb_prng_state) & 1;
    rb_prng_state = (rb_prng_state << 1) | feedback;
    uint32_t val = rb_prng_state;
    val ^= val >> 11; val ^= val << 7; val ^= val >> 16;
    return (gf256)(val & 0xFF);
}

static void rb_prng_rand_bytes(gf256* buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] = rb_prng_rand_gf256();
}

/* ── Rainbow Parameter Utilities (L3) ──────────────────────── */

size_t rainbow_n_vars(const rainbow_params_t* p) {
    if (!p || p->u == 0) return 0;
    /* n = v_0 + o_0 + o_1 + ... + o_{u-1} */
    /* v_0 is first layer vinegar count */
    size_t n = p->v[0];
    for (size_t i = 0; i < p->u; i++) {
        n += p->o[i];
    }
    return n;
}

size_t rainbow_n_eqns(const rainbow_params_t* p) {
    if (!p || p->u == 0) return 0;
    size_t m = 0;
    for (size_t i = 0; i < p->u; i++) {
        m += p->o[i];  /* m_i = o_i */
    }
    return m;
}

void rainbow_params_default(rainbow_params_t* p) {
    if (!p) return;
    /* SL1 parameters (NIST security level 1): u=2 layers */
    p->u = 2;
    p->o = (size_t*)malloc(2 * sizeof(size_t));
    p->v = (size_t*)malloc(2 * sizeof(size_t));
    if (!p->o || !p->v) { free(p->o); free(p->v); p->u = 0; return; }
    p->o[0] = 68;  p->o[1] = 48;
    p->v[0] = 100; p->v[1] = p->v[0] + p->o[0]; /* = 168 */
}

/* ── Rainbow Central Map Generation (L2, L3) ──────────────── */

rainbow_central_t* rainbow_central_random(const rainbow_params_t* p) {
    if (!p || p->u == 0) return NULL;
    size_t n = rainbow_n_vars(p);
    size_t m = rainbow_n_eqns(p);

    rainbow_central_t* cm = (rainbow_central_t*)malloc(sizeof(rainbow_central_t));
    if (!cm) return NULL;
    cm->params.u = p->u;
    cm->params.o = (size_t*)malloc(p->u * sizeof(size_t));
    cm->params.v = (size_t*)malloc(p->u * sizeof(size_t));
    if (!cm->params.o || !cm->params.v) {
        free(cm->params.o); free(cm->params.v); free(cm); return NULL;
    }
    memcpy(cm->params.o, p->o, p->u * sizeof(size_t));
    memcpy(cm->params.v, p->v, p->u * sizeof(size_t));

    cm->F = mq_map_alloc(m, n);
    if (!cm->F) {
        free(cm->params.o); free(cm->params.v); free(cm); return NULL;
    }

    /* Generate each layer's polynomials */
    size_t eq_idx = 0;
    for (size_t layer = 0; layer < p->u; layer++) {
        size_t o_l = p->o[layer];
        size_t v_l = p->v[layer];  /* vinegar variables up to v_l + o_l */

        for (size_t k = 0; k < o_l; k++) {
            mq_poly_t* fk = cm->F->polys[eq_idx + k];

            /* Vinegar indices: 0 .. v_l-1 */
            /* Oil indices for this layer: v_l .. v_l + o_l - 1 */

            /* V×V quadratic terms: all vinegar vars with each other */
            for (size_t i = 0; i < v_l; i++) {
                for (size_t j = i; j < v_l; j++) {
                    gf256 r = rb_prng_rand_gf256();
                    if ((r & 0x03) == 0)
                        mq_poly_set_quadratic(fk, i, j, rb_prng_rand_gf256());
                }
            }

            /* V×O quadratic terms: vinegar × oil */
            for (size_t i = 0; i < v_l; i++) {
                for (size_t j = v_l; j < v_l + o_l; j++) {
                    gf256 r = rb_prng_rand_gf256();
                    if ((r & 0x03) == 0)
                        mq_poly_set_quadratic(fk, i, j, rb_prng_rand_gf256());
                }
            }

            /* O×O quadratic terms within this layer: FORBIDDEN (left as 0) */

            /* Higher layer variables (above v_l + o_l): FORBIDDEN in this layer */

            /* Linear terms: all variables v_1 to v_l+o_l */
            for (size_t i = 0; i < v_l + o_l; i++) {
                gf256 r = rb_prng_rand_gf256();
                if ((r & 0x07) == 0)
                    mq_poly_set_linear(fk, i, rb_prng_rand_gf256());
            }

            /* Constant */
            mq_poly_set_constant(fk, rb_prng_rand_gf256());
        }
        eq_idx += o_l;
    }

    return cm;
}

void rainbow_central_free(rainbow_central_t* cm) {
    if (!cm) return;
    mq_map_free(cm->F);
    free(cm->params.o);
    free(cm->params.v);
    free(cm);
}

/* ── Layered Oil Solving (L5) ─────────────────────────────── */

/* Given central map F and targets t, solve one layer at a time.
 * For layer L: fix vinegar (from previous layers + random for v_0)
 * → solve linear system for o_L.
 *
 * Returns 1 on success, 0 on failure (singular system). */
static int rainbow_solve_layers(gf256* x, const rainbow_central_t* cm,
                                 const gf256* targets, int max_retries) {
    if (!x || !cm || !targets) return 0;
    size_t u = cm->params.u;
    size_t n = rainbow_n_vars(&cm->params);

    gf256* full_x = (gf256*)calloc(n, sizeof(gf256));
    if (!full_x) return 0;

    size_t eq_offset = 0;
    int success = 0;

    for (size_t layer = 0; layer < u; layer++) {
        size_t o_l = cm->params.o[layer];
        size_t v_l = cm->params.v[layer];
        /* n_l = v_l + o_l (variables relevant up to this layer) */

        /* Generate random vinegar values for v_0 layer, or reuse from previous */
        if (layer == 0) {
            /* v_0 = cm->params.v[0] */
            for (int attempt = 0; attempt < max_retries; attempt++) {
                /* Random vinegar values (only for v_0!) */
                rb_prng_rand_bytes(full_x, v_l);

                /* Build linear system A (o_l × o_l), b (o_l) */
                gf256_matrix* A = gf256_matrix_alloc(o_l, o_l);
                gf256* b = (gf256*)malloc(o_l * sizeof(gf256));
                if (!A || !b) { gf256_matrix_free(A); free(b); goto fail; }

                /* Fill b from targets */
                memcpy(b, targets + eq_offset, o_l * sizeof(gf256));

                for (size_t k = 0; k < o_l; k++) {
                    mq_poly_t* fk = cm->F->polys[eq_offset + k];
                    /* Compute known part: f_k(x with oil=0) */
                    gf256* x_temp = (gf256*)calloc(n, sizeof(gf256));
                    memcpy(x_temp, full_x, v_l * sizeof(gf256));
                    gf256 known = mq_poly_eval(fk, x_temp);
                    b[k] ^= known;
                    free(x_temp);

                    /* Build row k of A: for oil var j */
                    for (size_t j = 0; j < o_l; j++) {
                        size_t idx_j = v_l + j;
                        gf256 a_kj = fk->linear[idx_j]; /* linear coeff */
                        /* Cross terms with vinegar */
                        for (size_t i = 0; i < v_l; i++) {
                            gf256 q = mq_poly_get_quadratic(fk,
                                (i < idx_j) ? i : idx_j,
                                (i < idx_j) ? idx_j : i);
                            if (q != 0)
                                a_kj ^= gf256_mul(q, full_x[i]);
                        }
                        A->data[k * o_l + j] = a_kj;
                    }
                }

                /* Solve */
                size_t rank = gf256_gaussian_elim(A, b, o_l, o_l);

                if (rank < o_l) {
                    gf256_matrix_free(A); free(b);
                    continue; /* Singular, retry */
                }

                /* Back-substitution */
                for (int j = (int)o_l - 1; j >= 0; j--) {
                    gf256 sum = b[(size_t)j];
                    for (size_t kk = (size_t)(j + 1); kk < o_l; kk++) {
                        sum ^= gf256_mul(A->data[(size_t)j * o_l + kk],
                                         full_x[v_l + kk]);
                    }
                    full_x[v_l + (size_t)j] = sum;
                }

                gf256_matrix_free(A); free(b);
                goto layer_done;
            }
            /* All retries failed */
            goto fail;

        } else {
            /* For layers > 0: vinegar = all previous variables.
             * No randomness needed. Just solve the linear system. */
            gf256_matrix* A = gf256_matrix_alloc(o_l, o_l);
            gf256* b = (gf256*)malloc(o_l * sizeof(gf256));
            if (!A || !b) { gf256_matrix_free(A); free(b); goto fail; }

            memcpy(b, targets + eq_offset, o_l * sizeof(gf256));

            for (size_t k = 0; k < o_l; k++) {
                mq_poly_t* fk = cm->F->polys[eq_offset + k];
                gf256* x_temp = (gf256*)calloc(n, sizeof(gf256));
                memcpy(x_temp, full_x, v_l * sizeof(gf256));
                gf256 known = mq_poly_eval(fk, x_temp);
                b[k] ^= known;
                free(x_temp);

                for (size_t j = 0; j < o_l; j++) {
                    size_t idx_j = v_l + j;
                    gf256 a_kj = fk->linear[idx_j];
                    for (size_t i = 0; i < v_l; i++) {
                        gf256 q = mq_poly_get_quadratic(fk,
                            (i < idx_j) ? i : idx_j,
                            (i < idx_j) ? idx_j : i);
                        if (q != 0)
                            a_kj ^= gf256_mul(q, full_x[i]);
                    }
                    A->data[k * o_l + j] = a_kj;
                }
            }

            size_t rank = gf256_gaussian_elim(A, b, o_l, o_l);
            if (rank < o_l) {
                gf256_matrix_free(A); free(b);
                goto fail;  /* No retry for deterministic layers */
            }

            for (int j = (int)o_l - 1; j >= 0; j--) {
                gf256 sum = b[(size_t)j];
                for (size_t kk = (size_t)(j + 1); kk < o_l; kk++) {
                    sum ^= gf256_mul(A->data[(size_t)j * o_l + kk],
                                     full_x[v_l + kk]);
                }
                full_x[v_l + (size_t)j] = sum;
            }
            gf256_matrix_free(A); free(b);
        }

layer_done:
        eq_offset += o_l;
    }

    success = 1;
    memcpy(x, full_x, n * sizeof(gf256));

fail:
    free(full_x);
    return success;
}

/* ── Rainbow Key Generation (L1, L5) ──────────────────────── */

rainbow_keypair_t* rainbow_keygen(const rainbow_params_t* params) {
    if (!params || params->u == 0) return NULL;
    size_t n = rainbow_n_vars(params);
    size_t m = rainbow_n_eqns(params);

    rainbow_keypair_t* kp = (rainbow_keypair_t*)malloc(sizeof(rainbow_keypair_t));
    if (!kp) return NULL;
    kp->params.u = params->u;
    kp->params.o = (size_t*)malloc(params->u * sizeof(size_t));
    kp->params.v = (size_t*)malloc(params->u * sizeof(size_t));
    if (!kp->params.o || !kp->params.v) {
        free(kp->params.o); free(kp->params.v); free(kp); return NULL;
    }
    memcpy(kp->params.o, params->o, params->u * sizeof(size_t));
    memcpy(kp->params.v, params->v, params->u * sizeof(size_t));

    /* Generate central map F */
    kp->F = rainbow_central_random(params);
    if (!kp->F) {
        free(kp->params.o); free(kp->params.v); free(kp); return NULL;
    }

    /* Generate affine transforms */
    kp->S = affine_alloc(n);
    kp->T = affine_alloc(m);
    if (!kp->S || !kp->T) {
        rainbow_central_free(kp->F);
        affine_free(kp->S); affine_free(kp->T);
        free(kp->params.o); free(kp->params.v); free(kp);
        return NULL;
    }
    affine_random_invertible(kp->S);
    affine_random_invertible(kp->T);

    /* Public key: P = T ∘ F ∘ S */
    kp->P = mq_map_full_compose(kp->T, kp->F->F, kp->S);
    if (!kp->P) {
        rainbow_central_free(kp->F);
        affine_free(kp->S); affine_free(kp->T);
        free(kp->params.o); free(kp->params.v); free(kp);
        return NULL;
    }

    return kp;
}

void rainbow_keypair_free(rainbow_keypair_t* kp) {
    if (!kp) return;
    mq_map_free(kp->P);
    rainbow_central_free(kp->F);
    affine_free(kp->S);
    affine_free(kp->T);
    free(kp->params.o);
    free(kp->params.v);
    free(kp);
}

/* ── Sign (L5) ────────────────────────────────────────────── */

gf256* rainbow_sign(const rainbow_keypair_t* kp,
                    const gf256* message_hash, int max_retries) {
    if (!kp || !message_hash) return NULL;
    size_t n = rainbow_n_vars(&kp->params);
    size_t m = rainbow_n_eqns(&kp->params);

    /* Step 1: h' = T^{-1}(message_hash) */
    gf256* h_prime = (gf256*)malloc(m * sizeof(gf256));
    if (!h_prime) return NULL;
    affine_inv_apply(h_prime, kp->T, message_hash);

    /* Step 2: Solve central map */
    gf256* x = (gf256*)calloc(n, sizeof(gf256));
    if (!x) { free(h_prime); return NULL; }

    int solved = rainbow_solve_layers(x, kp->F, h_prime, max_retries);
    if (!solved) { free(h_prime); free(x); return NULL; }

    /* Step 3: s = S^{-1}(x) */
    gf256* sig = (gf256*)malloc(n * sizeof(gf256));
    if (sig) {
        affine_inv_apply(sig, kp->S, x);
    }

    free(h_prime);
    free(x);
    return sig;
}

/* ── Verify (L5) ──────────────────────────────────────────── */

int rainbow_verify(const rainbow_keypair_t* kp,
                   const gf256* message_hash,
                   const gf256* signature) {
    if (!kp || !message_hash || !signature) return 0;
    size_t m = rainbow_n_eqns(&kp->params);
    gf256* result = (gf256*)malloc(m * sizeof(gf256));
    if (!result) return 0;
    mq_map_eval(result, kp->P, signature);
    int valid = 1;
    for (size_t i = 0; i < m; i++) {
        if (result[i] != message_hash[i]) { valid = 0; break; }
    }
    free(result);
    return valid;
}

/* ── Beullens Attack Simulation (L8, L9) ──────────────────── */

/* Beullens rank attack exploits that public key polynomials have
 * low-rank associated quadratic forms.
 *
 * For each public polynomial p_k, its quadratic form Q_k has rank
 * at most v_u + o_u (for layer u), which is less than n.
 *
 * The attack finds linear combinations of public polynomials whose
 * quadratic forms have minimum rank, revealing the oil subspace.
 *
 * Here we implement a simplified version: we compute the rank of
 * each public polynomial's quadratic form and check if it matches
 * the expected OV structure. */
int rainbow_beullens_attack(const rainbow_keypair_t* kp,
                             affine_transform_t** recovered_S) {
    if (!kp) return 0;
    size_t n = rainbow_n_vars(&kp->params);
    size_t m = rainbow_n_eqns(&kp->params);

    /* For each public polynomial, compute the rank of its quadratic form.
     * In a genuine Rainbow public key, each Q_k has rank ≤ v_u+o_u < n.
     * A random quadratic form over GF(256)^n has rank = n with high prob. */
    int layers_found = 0;

    /* We compute the rank of the quadratic form for each public polynomial.
     * If the maximum rank is less than n, the OV structure is detectable. */
    size_t max_rank_seen = 0;
    for (size_t k = 0; k < m; k++) {
        mq_poly_t* pk = kp->P->polys[k];
        /* Build the quadratic form matrix Q: n×n symmetric over GF(256).
         * Q[i][j] = quadratic coefficient of x_i x_j */
        gf256_matrix* Q = gf256_matrix_alloc(n, n);
        if (!Q) continue;

        for (size_t i = 0; i < n; i++) {
            for (size_t j = 0; j < n; j++) {
                Q->data[i * n + j] = mq_poly_get_quadratic(pk,
                    (i < j) ? i : j, (i < j) ? j : i);
            }
        }

        /* Compute rank of Q via Gaussian elimination */
        gf256* b_rank = (gf256*)calloc(n, sizeof(gf256));
        gf256_matrix* Q_copy = gf256_matrix_alloc(n, n);
        if (Q_copy) {
            memcpy(Q_copy->data, Q->data, n * n * sizeof(gf256));
            size_t rank = gf256_gaussian_elim(Q_copy, b_rank, n, n);
            if (rank > max_rank_seen) max_rank_seen = rank;
            gf256_matrix_free(Q_copy);
        }
        free(b_rank);
        gf256_matrix_free(Q);
    }

    /* If max quadratic rank < n, the structure is detectable.
     * For Rainbow SL1: n = v1+o1+o2 = 100+68+48 = 216,
     * max rank should be ≤ 100+48 = 148 < 216. */
    if (max_rank_seen < n) {
        layers_found = 1;
        /* In the full Beullens attack, one would recover the
         * oil subspace via eigenvector analysis. Here we just
         * detect vulnerability. */
    }

    /* Return a flag indicating vulnerability was detected.
     * If recovered_S is requested, we allocate a dummy transform. */
    if (recovered_S && layers_found) {
        *recovered_S = affine_alloc(n);
    }

    return layers_found;
}

/* ── Parameter Analysis (L7, L8) ──────────────────────────── */

int rainbow_security_bits(const rainbow_params_t* p) {
    if (!p || p->u == 0) return 0;
    /* Beullens attack complexity: O(q^{v_1}) where q=256=2^8.
     * log2 O(q^{v_1}) = 8 * v_1.
     * For SL1: v_1 = 100 → 800 bits (if only v_1 matters).
     * Actually Beullens attack complexity is O(q^{o_1 + o_2}) = O(2^{8*116}) ≈ 928 bits.
     * But practical attack is much faster due to structure.
     * After Beullens, we estimate: ~2^{v_1 * 2/3} for SL parameters.
     * Simplified: use 2/3 of v_1 * 8 as effective bits.
     */
    int bits = (int)((double)p->v[0] * 8.0 * 0.667);
    return bits;
}

size_t rainbow_public_key_bytes(const rainbow_params_t* p) {
    size_t n = rainbow_n_vars(p);
    size_t m = rainbow_n_eqns(p);
    size_t poly_bytes = n + (n * (n + 1)) / 2 + 1;
    return m * poly_bytes * sizeof(gf256);
}

size_t rainbow_signature_bytes(const rainbow_params_t* p) {
    return rainbow_n_vars(p) * sizeof(gf256);
}

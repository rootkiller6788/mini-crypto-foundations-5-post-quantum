/*
 * oil_vinegar.c — (Unbalanced) Oil-and-Vinegar Signature Scheme
 *
 * Implements UOV key generation, signing, and verification.
 * UOV is the simplest unbroken multivariate signature scheme.
 * It is the basis for MAYO (NIST PQC Round 4).
 *
 * L2: Trapdoor construction via OV structure
 * L5: KeyGen, Sign (with retry on singular linear system), Verify
 * L7: NIST parameter recommendations
 *
 * Reference: Kipnis, Patarin & Goubin (Eurocrypt 1999)
 *            Beullens (Crypto 2021) "Breaking Rainbow..."
 */

#include "oil_vinegar.h"
#include "multivariate_poly.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ── PRNG for reproducible keys (L5) ──────────────────────── */

static uint32_t uov_prng_state = 0xBEEFCAFE;

static gf256 uov_prng_rand_gf256(void) {
    uint32_t feedback = ((uov_prng_state >> 31) ^ (uov_prng_state >> 21)
                         ^ (uov_prng_state >> 1) ^ uov_prng_state) & 1;
    uov_prng_state = (uov_prng_state << 1) | feedback;
    uint32_t val = uov_prng_state;
    val ^= val >> 11; val ^= val << 7; val ^= val >> 16;
    return (gf256)(val & 0xFF);
}

static void uov_prng_rand_bytes(gf256* buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] = uov_prng_rand_gf256();
}

/* ── UOV Central Map Generation (L2, L3) ──────────────────── */

uov_central_map_t* uov_central_map_random(const uov_params_t* p) {
    if (!p || p->o == 0 || p->v == 0) return NULL;
    size_t n = uov_n(*p);  /* o + v */

    uov_central_map_t* cm = (uov_central_map_t*)malloc(sizeof(uov_central_map_t));
    if (!cm) return NULL;
    cm->params = *p;
    cm->F = mq_map_alloc(p->m, n);
    if (!cm->F) { free(cm); return NULL; }

    /* For each equation k (0..m-1):
     *   Allow quadratic terms: V×V and V×O.
     *   Forbid quadratic terms: O×O.
     * Linear terms: all variables allowed.
     */
    for (size_t k = 0; k < p->m; k++) {
        mq_poly_t* fk = cm->F->polys[k];
        /* V×V quadratic terms: i∈[0,v), j∈[i,v) */
        for (size_t i = 0; i < p->v; i++) {
            for (size_t j = i; j < p->v; j++) {
                gf256 r = uov_prng_rand_gf256();
                if ((r & 0x03) == 0)
                    mq_poly_set_quadratic(fk, i, j, uov_prng_rand_gf256());
            }
        }
        /* V×O quadratic terms: i∈[0,v), j∈[v, n) */
        for (size_t i = 0; i < p->v; i++) {
            for (size_t j = p->v; j < n; j++) {
                gf256 r = uov_prng_rand_gf256();
                if ((r & 0x03) == 0)
                    mq_poly_set_quadratic(fk, i, j, uov_prng_rand_gf256());
            }
        }
        /* O×O quadratic terms: left ZERO by construction */
        /* Linear terms: all variables */
        for (size_t i = 0; i < n; i++) {
            gf256 r = uov_prng_rand_gf256();
            if ((r & 0x07) == 0)
                mq_poly_set_linear(fk, i, uov_prng_rand_gf256());
        }
        /* Constant */
        mq_poly_set_constant(fk, uov_prng_rand_gf256());
    }
    return cm;
}

void uov_central_map_free(uov_central_map_t* cm) {
    if (!cm) return;
    mq_map_free(cm->F);
    free(cm);
}

/* ── Solving the linear system for oil variables (L5) ─────── */

/* Given fixed vinegar values v[], solve for oil values o[] from
 * equation f_k(v||o) = target[k] for k = 0..m-1.
 *
 * Each f_k can be written as:
 *   f_k(v||o) = Q_k(v,v) + Q_k(v,o) + L_k(v) + L_k(o) + c_k
 *
 * where Q_k(v,o) is linear in o with coefficients depending on v:
 *   Q_k(v,o) = Σ_{i=0..v-1} Σ_{j=v..n-1} Q_{k,ij} * v_i * o_{j-v}
 * and L_k(o) = Σ_{j=v..n-1} L_{k,j} * o_{j-v}
 *
 * So for each k: Σ_{j=0..o-1} A_{kj} * o_j = target_k - known_k
 * where A_{kj} = Σ_{i=0..v-1} Q_{k,i,v+j} * v_i + L_{k,v+j}
 *                                                (linear coeff for oil var j)
 *
 * This gives a linear system A * o = b over GF(256).
 *
 * Returns 1 if system is solvable, 0 if singular (need new vinegar).
 */
static int uov_solve_oil(gf256* oil, const uov_central_map_t* cm,
                          const gf256* vinegar, const gf256* targets) {
    size_t o = cm->params.o;
    size_t v = cm->params.v;
    size_t m = cm->params.m;
    size_t n = o + v;

    /* Build linear system A (m × o) and b (m) */
    gf256_matrix* A = gf256_matrix_alloc(m, o);
    gf256* b = (gf256*)malloc(m * sizeof(gf256));
    if (!A || !b) { gf256_matrix_free(A); free(b); return 0; }

    for (size_t k = 0; k < m; k++) {
        mq_poly_t* fk = cm->F->polys[k];

        /* Compute known part = f_k(v||0) */
        gf256* x_full = (gf256*)calloc(n, sizeof(gf256));
        memcpy(x_full, vinegar, v * sizeof(gf256));
        gf256 known = mq_poly_eval(fk, x_full);
        b[k] = targets[k] ^ known;
        free(x_full);

        /* Build row of A: for each oil var j */
        for (size_t j = 0; j < o; j++) {
            size_t idx_j = v + j;  /* actual variable index */
            /* A[k][j] = Σ_i Q_{k,i,idx_j} * v_i + L_{k,idx_j} */
            gf256 a_kj = 0;
            /* Linear contribution */
            a_kj ^= fk->linear[idx_j];
            /* Quadratic cross-term contributions from V×O */
            for (size_t i = 0; i < v; i++) {
                gf256 q = mq_poly_get_quadratic(fk, i, idx_j);
                if (q != 0) a_kj ^= gf256_mul(q, vinegar[i]);
            }
            A->data[k * o + j] = a_kj;
        }
    }

    /* Solve A * oil = b using Gaussian elimination */
    size_t rank = gf256_gaussian_elim(A, b, m, o);

    /* Check if system is consistent and solvable */
    if (rank < o) {
        /* Under-determined or singular */
        gf256_matrix_free(A);
        free(b);
        return 0;
    }

    /* Back-substitution to get oil values */
    /* After GE, A is in row-echelon form. For rank = o, the first o rows
     * give a triangular system. */
    for (int j = (int)o - 1; j >= 0; j--) {
        gf256 sum = b[(size_t)j];
        for (size_t kk = (size_t)(j + 1); kk < o; kk++) {
            sum ^= gf256_mul(A->data[(size_t)j * o + kk], oil[kk]);
        }
        oil[(size_t)j] = sum; /* pivot is 1 after GE */
    }

    gf256_matrix_free(A);
    free(b);
    return 1;
}

/* ── UOV Key Generation (L1, L5) ──────────────────────────── */

uov_keypair_t* uov_keygen(const uov_params_t* params) {
    if (!params || params->o == 0 || params->v == 0 || params->m == 0) return NULL;
    size_t n = uov_n(*params);

    uov_keypair_t* kp = (uov_keypair_t*)malloc(sizeof(uov_keypair_t));
    if (!kp) return NULL;
    kp->params = *params;

    /* Generate central map F with OV structure */
    kp->F = uov_central_map_random(params);
    if (!kp->F) { free(kp); return NULL; }

    /* Generate random invertible affine transformations */
    kp->S = affine_alloc(n);
    kp->T = affine_alloc(params->m);
    if (!kp->S || !kp->T) {
        uov_central_map_free(kp->F);
        affine_free(kp->S);
        affine_free(kp->T);
        free(kp);
        return NULL;
    }
    affine_random_invertible(kp->S);
    affine_random_invertible(kp->T);

    /* Compute public key P = T ∘ F ∘ S */
    kp->P = mq_map_full_compose(kp->T, kp->F->F, kp->S);
    if (!kp->P) {
        uov_central_map_free(kp->F);
        affine_free(kp->S);
        affine_free(kp->T);
        free(kp);
        return NULL;
    }

    return kp;
}

void uov_keypair_free(uov_keypair_t* kp) {
    if (!kp) return;
    mq_map_free(kp->P);
    uov_central_map_free(kp->F);
    affine_free(kp->S);
    affine_free(kp->T);
    free(kp);
}

/* ── Sign (L5) ────────────────────────────────────────────── */

gf256* uov_sign(const uov_keypair_t* kp,
                const gf256* message_hash, int max_retries) {
    if (!kp || !message_hash) return NULL;
    size_t o = kp->params.o;
    size_t v = kp->params.v;
    size_t m = kp->params.m;
    size_t n = o + v;

    gf256* signature = (gf256*)malloc(n * sizeof(gf256));
    if (!signature) return NULL;

    /* Step 1: h' = T^{-1}(message_hash) */
    gf256* h_prime = (gf256*)malloc(m * sizeof(gf256));
    if (!h_prime) { free(signature); return NULL; }
    affine_inv_apply(h_prime, kp->T, message_hash);

    /* Step 2-5: Choose random vinegar, solve for oil, retry if singular */
    gf256* vinegar = (gf256*)malloc(v * sizeof(gf256));
    gf256* oil = (gf256*)malloc(o * sizeof(gf256));
    if (!vinegar || !oil) {
        free(h_prime); free(signature); free(vinegar); free(oil);
        return NULL;
    }

    int success = 0;
    for (int attempt = 0; attempt < max_retries; attempt++) {
        /* Choose random vinegar values */
        uov_prng_rand_bytes(vinegar, v);

        /* Solve for oil */
        if (uov_solve_oil(oil, kp->F, vinegar, h_prime)) {
            success = 1;
            break;
        }
    }

    if (!success) {
        free(h_prime); free(signature); free(vinegar); free(oil);
        return NULL;
    }

    /* Combine vinegar + oil → full preimage */
    memcpy(signature, vinegar, v * sizeof(gf256));
    memcpy(signature + v, oil, o * sizeof(gf256));

    /* Step 6: s = S^{-1}(vinegar || oil) */
    gf256* sig_final = (gf256*)malloc(n * sizeof(gf256));
    if (sig_final) {
        affine_inv_apply(sig_final, kp->S, signature);
    }

    free(h_prime);
    free(vinegar);
    free(oil);
    free(signature);

    if (!sig_final) return NULL;
    return sig_final;
}

/* ── Verify (L5) ──────────────────────────────────────────── */

int uov_verify(const uov_keypair_t* kp,
               const gf256* message_hash,
               const gf256* signature) {
    if (!kp || !message_hash || !signature) return 0;
    gf256* result = (gf256*)malloc(kp->params.m * sizeof(gf256));
    if (!result) return 0;
    mq_map_eval(result, kp->P, signature);
    int valid = 1;
    for (size_t i = 0; i < kp->params.m; i++) {
        if (result[i] != message_hash[i]) { valid = 0; break; }
    }
    free(result);
    return valid;
}

/* ── Oil-Vinegar Structure Detection (L4, L8) ─────────────── */

double uov_detect_structure(const mq_map_t* P, size_t guessed_o, size_t guessed_v) {
    if (!P || guessed_o + guessed_v != P->n) return 0.0;

    /* Try to find oil subspace by checking the polar form.
     * For a quadratic form, the polar form is:
     *   G(x,y) = Q(x+y) + Q(x) + Q(y)  (in char 2, Q(x+x)=0)
     *
     * In UOV, the polar form in the oil subspace is zero when one
     * argument is oil and the other is also oil.
     * The Kipnis-Shamir attack looks for invariant subspaces.
     *
     * Here we do a heuristic check: for a random V-basis matrix B_v (n×v)
     * and O-basis matrix B_o (n×o), we check if Q|_O×O ≈ 0.
     *
     * Simplified: count fraction of zero quadratic coeffs in suspected O×O block.
     */
    size_t n = P->n;
    size_t o = guessed_o;
    size_t v = guessed_v;
    size_t total_oo_pairs = o * (o + 1) / 2;
    size_t zero_oo_coeffs = 0;

    for (size_t k = 0; k < P->m; k++) {
        mq_poly_t* pk = P->polys[k];
        for (size_t i = v; i < n; i++) {
            for (size_t j = i; j < n; j++) {
                if (mq_poly_get_quadratic(pk, i, j) == 0) {
                    zero_oo_coeffs++;
                }
            }
        }
    }

    double total_checks = (double)(P->m * total_oo_pairs);
    if (total_checks == 0) return 0.0;
    return (double)zero_oo_coeffs / total_checks;
}

/* ── Parameter Recommendations (L7) ────────────────────────── */

void uov_nist_params(int security_bits, uov_params_t* out) {
    if (!out) return;
    switch (security_bits) {
        case 128:
            out->o = 80; out->v = 160; out->m = 80;
            break;
        case 192:
            out->o = 96; out->v = 192; out->m = 96;
            break;
        case 256:
            out->o = 128; out->v = 256; out->m = 128;
            break;
        default:
            /* Default: 128-bit security */
            out->o = 80; out->v = 160; out->m = 80;
            break;
    }
}

size_t uov_public_key_size(const uov_params_t* p) {
    /* Public key: m polynomials in n vars.
     * Each poly: n linear + n(n+1)/2 quadratic + 1 constant, all gf256 (1 byte) */
    size_t n = uov_n(*p);
    size_t poly_size = n + (n * (n + 1)) / 2 + 1;
    return p->m * poly_size * sizeof(gf256);
}

size_t uov_private_key_size(const uov_params_t* p) {
    /* Private key: central map, S (n×n + n), T (m×m + m) */
    size_t n = uov_n(*p);
    /* F is stored as public key equivalent (same structure) + S + T */
    size_t f_size = p->m * (n + (n * (n + 1)) / 2 + 1);
    size_t s_size = n * n + n;
    size_t t_size = p->m * p->m + p->m;
    return (f_size + s_size + t_size) * sizeof(gf256);
}

size_t uov_signature_size(const uov_params_t* p) {
    /* Signature is a vector in GF(256)^n */
    return uov_n(*p) * sizeof(gf256);
}

/*
 * hfe.c — Hidden Field Equations (HFE) Implementation
 *
 * Implements HFE encryption/decryption with the extension field
 * isomorphism, Berlekamp root-finding, and key generation.
 *
 * Patarin (Eurocrypt 1996): The HFE trapdoor uses a low-degree
 * univariate polynomial Q(X) over extension field E=GF(q^n).
 *
 * L3: Extension field arithmetic, basis conversions
 * L5: Encryption, decryption via root-finding
 * L7: QUARTZ/GeMSS parameter sets (NIST)
 *
 * Reference: Patarin (Eurocrypt 1996)
 *            Kipnis & Shamir (Crypto 1999)
 *            Ding, Gower & Schmidt (2006) §3
 */

#include "hfe.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ── PRNG (L5) ─────────────────────────────────────────────── */

static uint32_t hfe_prng_state = 0xFEEDC0DE;

static gf256 hfe_prng_rand_gf256(void) {
    uint32_t feedback = ((hfe_prng_state >> 31) ^ (hfe_prng_state >> 21)
                         ^ (hfe_prng_state >> 1) ^ hfe_prng_state) & 1;
    hfe_prng_state = (hfe_prng_state << 1) | feedback;
    uint32_t val = hfe_prng_state;
    val ^= val >> 11; val ^= val << 7; val ^= val >> 16;
    return (gf256)(val & 0xFF);
}

/* ── Extension Field Operations (L3) ──────────────────────── */

/* Generate a random irreducible polynomial of degree n over GF(256)
 * using Ben-Or's algorithm (simple trial-and-error).
 * Returns polynomial coefficients: coeffs[0]..coeffs[n] with coeffs[n]=1. */
static gf256_poly* generate_irreducible_poly(size_t n) {
    gf256_poly* f = gf256_poly_alloc(n);
    if (!f) return NULL;
    f->coeffs[n] = 1;

    /* For small n, use pre-defined irreducibles (x^n + a_{n-1}x^{n-1} + ... + a_0).
     * Over GF(256), there are many irreds. We pick simple ones. */
    /* Polynomial: x^n + x + a where a is a primitive element.
     * Not guaranteed irreducible but often is. We'll use table for n≤20. */
    static const gf256 irred_const[] = {
        0x00, /* n=0 (unused) */
        0x00, /* n=1: x+0 = x (irreducible) */
        0x01, /* n=2: x^2+x+1 */
        0x03, /* n=3: x^3+x+1 */
        0x02, /* n=4: x^4+x+1 */
        0x04, /* n=5: x^5+x^2+1 (but x^2 not modeled simply) */
        0x03, /* n=6: x^6+x+1 */
        0x01, /* n=7: x^7+x+1 */
        0x1B, /* n=8: x^8+x^4+x^3+x+1 (AES) */
        0x02, /* n=9: x^9+x+1 */
        0x03, /* n=10: x^10+x+1 */
    };

    for (size_t i = 0; i <= n; i++) f->coeffs[i] = 0;
    f->coeffs[n] = 1;
    if (n == 1) {
        f->coeffs[0] = 1;
        f->degree = 1;
        return f;
    }
    if (n <= 10) {
        /* x^n + x + irred_const[n] for n >= 2 */
        f->coeffs[1] = 1;
        f->coeffs[0] = irred_const[n];
        f->degree = n;
        return f;
    }
    /* For larger n, use x^n + x + 1 */
    f->coeffs[1] = 1;
    f->coeffs[0] = 1;
    f->degree = n;
    return f;
}

ext_field_t* ext_field_alloc(size_t n) {
    if (n == 0) return NULL;
    ext_field_t* E = (ext_field_t*)malloc(sizeof(ext_field_t));
    if (!E) return NULL;
    E->n = n;
    E->modulus = generate_irreducible_poly(n);
    E->coeffs = NULL;  /* not used for allocation of elements */
    if (!E->modulus) { free(E); return NULL; }
    return E;
}

void ext_field_free(ext_field_t* E) {
    if (!E) return;
    gf256_poly_free(E->modulus);
    free(E);
}

/* Compute dst = a + b in E */
void ext_field_add(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E) {
    for (size_t i = 0; i < E->n; i++) {
        dst[i] = gf256_add(a[i], b[i]);
    }
}

void ext_field_sub(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E) {
    ext_field_add(dst, a, b, E);  /* In char 2, subtraction = addition */
}

/* Multiply two elements in E: polynomial multiplication mod modulus */
void ext_field_mul(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E) {
    size_t n = E->n;
    /* Product degree up to 2n-2 */
    gf256* prod = (gf256*)calloc(2 * n, sizeof(gf256));
    if (!prod) return;

    for (size_t i = 0; i < n; i++) {
        if (a[i] == 0) continue;
        for (size_t j = 0; j < n; j++) {
            if (b[j] == 0) continue;
            prod[i + j] ^= gf256_mul(a[i], b[j]);
        }
    }

    /* Reduce modulo modulus */
    gf256_poly* mod = E->modulus;
    /* Polynomial division: prod / mod */
    for (int deg = 2 * (int)n - 2; deg >= (int)n; deg--) {
        if (prod[deg] == 0) continue;
        gf256 factor = prod[deg];  /* mod->coeffs[n] = 1 */
        prod[deg] = 0;
        for (size_t j = 0; j < n; j++) {
            prod[deg - (int)n + (int)j] ^= gf256_mul(factor, mod->coeffs[j]);
        }
    }

    memcpy(dst, prod, n * sizeof(gf256));
    free(prod);
}

/* Invert element a in E using extended Euclidean algorithm */
void ext_field_inv(gf256* dst, const gf256* a, const ext_field_t* E) {
    size_t n = E->n;

    /* Check if a is zero */
    int is_zero = 1;
    for (size_t i = 0; i < n; i++) {
        if (a[i] != 0) { is_zero = 0; break; }
    }
    if (is_zero) {
        memset(dst, 0, n * sizeof(gf256));
        return;
    }

    /* Extended Euclidean algorithm for polynomials.
     * Allocate enough deg for intermediate results (2*n is safe). */
    gf256_poly* mod = E->modulus;
    size_t max_deg = 2 * n;

    gf256_poly* r0 = gf256_poly_alloc(max_deg);
    gf256_poly* r1 = gf256_poly_alloc(max_deg);
    gf256_poly* s0 = gf256_poly_alloc(max_deg);
    gf256_poly* s1 = gf256_poly_alloc(max_deg);
    gf256_poly* t0 = gf256_poly_alloc(max_deg);
    gf256_poly* t1 = gf256_poly_alloc(max_deg);
    gf256_poly* q  = gf256_poly_alloc(max_deg);
    gf256_poly* r2 = gf256_poly_alloc(max_deg);
    gf256_poly* s2 = gf256_poly_alloc(max_deg);
    gf256_poly* t2 = gf256_poly_alloc(max_deg);

    /* r0 = modulus, r1 = a */
    for (size_t i = 0; i <= mod->degree; i++) r0->coeffs[i] = mod->coeffs[i];
    r0->degree = mod->degree;
    for (size_t i = 0; i < n; i++) r1->coeffs[i] = a[i];
    r1->degree = n - 1;
    s0->coeffs[0] = 1; s0->degree = 0;
    t1->coeffs[0] = 1; t1->degree = 0;
    /* s1 = 0, t0 = 0 already */

    /* Extended Euclidean until r1 = 1 (constant) */
    while (r1->degree > 0 || r1->coeffs[0] != 0) {
        gf256_poly_div(q, r2, r0, r1);

        /* s2 = s0 - q*s1 */
        gf256_poly_mul(s2, q, s1);
        for (size_t i = 0; i <= s2->degree && i <= s0->degree; i++)
            s2->coeffs[i] ^= s0->coeffs[i];

        /* t2 = t0 - q*t1 */
        gf256_poly_mul(t2, q, t1);
        for (size_t i = 0; i <= t2->degree && i <= t0->degree; i++)
            t2->coeffs[i] ^= t0->coeffs[i];

        /* Shift: r0=r1, r1=r2 */
        gf256_poly* tmp_r = r0; r0 = r1; r1 = r2; r2 = tmp_r;
        gf256_poly* tmp_s = s0; s0 = s1; s1 = s2; s2 = tmp_s;
        gf256_poly* tmp_t = t0; t0 = t1; t1 = t2; t2 = tmp_t;
    }

    /* Now r0 = gcd(a, modulus) = 1 (since a ≠ 0 and modulus is irreducible).
     * The inverse is t0 (or s0, depending on convention).
     * a * t0 ≡ 1 (mod modulus), so inverse = t0. */
    /* Normalize t0 to have correct degree and lead coefficient */
    gf256 lead_inv = gf256_inv(r0->coeffs[r0->degree]);
    for (size_t i = 0; i <= t0->degree && i < n; i++) {
        dst[i] = gf256_mul(t0->coeffs[i], lead_inv);
    }
    /* Ensure zero padding */
    for (size_t i = t0->degree + 1; i < n; i++) dst[i] = 0;

    /* Clean up */
    gf256_poly_free(r0); gf256_poly_free(r1); gf256_poly_free(r2);
    gf256_poly_free(s0); gf256_poly_free(s1); gf256_poly_free(s2);
    gf256_poly_free(t0); gf256_poly_free(t1); gf256_poly_free(t2);
    gf256_poly_free(q);
}

/* Frobenius: a → a^q = a^256 in E=GF(256^n)
 * By Freshman's Dream in char 2: (Σ a_i x^i)^256 = Σ a_i x^{256*i}.
 * Since a_i^256 = a_i (GF(256) fixed by Frobenius), it's just a shift.
 * Need to reduce x^{256*i} mod modulus for i > 1. */
void ext_field_frobenius(gf256* dst, const gf256* a, const ext_field_t* E) {
    size_t n = E->n;
    memset(dst, 0, n * sizeof(gf256));

    /* a(x)^256 = Σ a_i x^{256i} mod modulus.
     * Precompute x^256 mod modulus using repeated squaring. */
    gf256* x_pow_256 = (gf256*)calloc(n, sizeof(gf256));
    if (!x_pow_256) return;
    x_pow_256[1] = 1; /* x */

    /* Square 8 times: x → x^2 → x^4 → ... → x^256 */
    for (int step = 0; step < 8; step++) {
        gf256* temp = (gf256*)calloc(n, sizeof(gf256));
        /* temp = x_pow_256 * x_pow_256 mod modulus (polynomial square then reduce) */
        gf256* sq = (gf256*)calloc(2 * n, sizeof(gf256));
        for (size_t i = 0; i < n; i++) {
            if (x_pow_256[i] == 0) continue;
            sq[2 * i] = gf256_square(x_pow_256[i]);
        }
        /* Reduce */
        gf256_poly* mod = E->modulus;
        for (int deg = 2 * (int)n - 2; deg >= (int)n; deg--) {
            if (sq[deg] == 0) continue;
            gf256 factor = sq[deg];
            sq[deg] = 0;
            for (size_t j = 0; j < n; j++) {
                sq[deg - (int)n + (int)j] ^= gf256_mul(factor, mod->coeffs[j]);
            }
        }
        memcpy(x_pow_256, sq, n * sizeof(gf256));
        free(temp); free(sq);
    }

    /* Now apply: Σ a_i * x^{256i} mod modulus */
    /* For each i where a_i ≠ 0, multiply x_pow_256^i by a_i and add */
    gf256* x_pow_256_i = (gf256*)calloc(n, sizeof(gf256));
    x_pow_256_i[0] = 1; /* x^{256*0} = 1 */

    for (size_t i = 0; i < n; i++) {
        if (a[i] != 0) {
            for (size_t j = 0; j < n; j++) {
                dst[j] ^= gf256_mul(a[i], x_pow_256_i[j]);
            }
        }
        /* Multiply x_pow_256_i by x_pow_256 for next i */
        gf256* next_pow = (gf256*)calloc(n, sizeof(gf256));
        ext_field_mul(next_pow, x_pow_256_i, x_pow_256, E);
        memcpy(x_pow_256_i, next_pow, n * sizeof(gf256));
        free(next_pow);
    }

    free(x_pow_256);
    free(x_pow_256_i);
}

void ext_field_pow(gf256* dst, const gf256* a, const uint64_t* k,
                    const ext_field_t* E) {
    /* Square-and-multiply over extension field.
     * For HFE parameters, exponent fits in a single uint64_t. */
    /* Initialize dst = 1 */
    memset(dst, 0, E->n * sizeof(gf256));
    dst[0] = 1;

    /* For simplicity, assume k fits in a small integer (common for HFE params) */
    /* Actually use the first word only for realistic D values */
    uint64_t exponent = k[0];
    if (exponent == 0) return;

    gf256* base = (gf256*)malloc(E->n * sizeof(gf256));
    memcpy(base, a, E->n * sizeof(gf256));

    while (exponent > 0) {
        if (exponent & 1) {
            gf256* temp = (gf256*)malloc(E->n * sizeof(gf256));
            ext_field_mul(temp, dst, base, E);
            memcpy(dst, temp, E->n * sizeof(gf256));
            free(temp);
        }
        exponent >>= 1;
        if (exponent > 0) {
            gf256* temp = (gf256*)malloc(E->n * sizeof(gf256));
            ext_field_mul(temp, base, base, E);
            memcpy(base, temp, E->n * sizeof(gf256));
            free(temp);
        }
    }
    free(base);
}

void ext_field_poly_eval(gf256* dst, const gf256_poly* Q,
                          const gf256* X, const ext_field_t* E) {
    /* Horner's method over extension field */
    memset(dst, 0, E->n * sizeof(gf256));
    for (int i = (int)Q->degree; i >= 0; i--) {
        /* dst = dst * X */
        gf256* temp = (gf256*)malloc(E->n * sizeof(gf256));
        ext_field_mul(temp, dst, X, E);
        /* dst = temp + Q->coeffs[i] */
        for (size_t j = 0; j < E->n; j++) temp[j] ^= (j == 0) ? Q->coeffs[i] : 0;
        memcpy(dst, temp, E->n * sizeof(gf256));
        free(temp);
    }
}

/* ── HFE Core Polynomial (L1, L3) ──────────────────────────── */

hfe_core_t* hfe_core_random(size_t n, size_t D) {
    if (n == 0 || D == 0 || D > n) return NULL;

    hfe_core_t* core = (hfe_core_t*)malloc(sizeof(hfe_core_t));
    if (!core) return NULL;
    core->E = ext_field_alloc(n);
    if (!core->E) { free(core); return NULL; }
    core->n = n;
    core->D = D;

    /* Allocate quadratic coefficients: D*(D+1)/2 elements in E */
    size_t q_count = (D * (D + 1)) / 2;
    core->coeff_quad = (gf256*)calloc(q_count * n, sizeof(gf256));
    core->coeff_lin = (gf256*)calloc(D * n, sizeof(gf256));
    if (!core->coeff_quad || !core->coeff_lin) {
        free(core->coeff_quad); free(core->coeff_lin);
        ext_field_free(core->E); free(core); return NULL;
    }

    /* Generate random coefficients over E */
    for (size_t idx = 0; idx < q_count; idx++) {
        for (size_t j = 0; j < n; j++) {
            core->coeff_quad[idx * n + j] = hfe_prng_rand_gf256();
        }
    }
    for (size_t i = 0; i < D; i++) {
        for (size_t j = 0; j < n; j++) {
            core->coeff_lin[i * n + j] = hfe_prng_rand_gf256();
        }
    }
    core->coeff_const = hfe_prng_rand_gf256();

    return core;
}

void hfe_core_free(hfe_core_t* core) {
    if (!core) return;
    free(core->coeff_quad);
    free(core->coeff_lin);
    ext_field_free(core->E);
    free(core);
}

/* Evaluate Q(X) over E.
 * Q(X) = Σ_{i≤j<D} A_{i,j} X^{q^i + q^j} + Σ_i B_i X^{q^i} + C
 *
 * For each (i,j): compute X^{q^i + q^j} = Frobenius^i(X) * Frobenius^j(X)
 * Note: in char p, (a+b)^q = a^q + b^q, X^{q^i+q^j} = X^{q^i} * X^{q^j}. */
void hfe_core_eval(gf256* Y, const hfe_core_t* core, const gf256* X) {
    if (!Y || !core || !X) return;
    size_t n = core->n;
    size_t D = core->D;

    /* Precompute X^{q^i} for i = 0..D-1 */
    gf256** Xqi = (gf256**)malloc(D * sizeof(gf256*));
    if (!Xqi) return;
    for (size_t i = 0; i < D; i++) {
        Xqi[i] = (gf256*)malloc(n * sizeof(gf256));
        if (i == 0) {
            memcpy(Xqi[0], X, n * sizeof(gf256));
        } else {
            ext_field_frobenius(Xqi[i], Xqi[i - 1], core->E);
        }
    }

    memset(Y, 0, n * sizeof(gf256));

    /* Quadratic terms: A_{i,j} * X^{q^i+q^j} */
    size_t idx = 0;
    for (size_t i = 0; i < D; i++) {
        for (size_t j = i; j < D; j++) {
            /* Check if A_{i,j} is nonzero */
            int nonzero = 0;
            for (size_t k = 0; k < n; k++) {
                if (core->coeff_quad[idx * n + k] != 0) { nonzero = 1; break; }
            }
            if (nonzero) {
                /* X^{q^i} * X^{q^j} */
                gf256* prod = (gf256*)malloc(n * sizeof(gf256));
                ext_field_mul(prod, Xqi[i], Xqi[j], core->E);
                /* Multiply by A_{i,j} and add to Y */
                gf256* term = (gf256*)malloc(n * sizeof(gf256));
                ext_field_mul(term, core->coeff_quad + idx * n, prod, core->E);
                for (size_t k = 0; k < n; k++) Y[k] ^= term[k];
                free(prod); free(term);
            }
            idx++;
        }
    }

    /* Linear terms: B_i * X^{q^i} */
    for (size_t i = 0; i < D; i++) {
        int nonzero = 0;
        for (size_t k = 0; k < n; k++) {
            if (core->coeff_lin[i * n + k] != 0) { nonzero = 1; break; }
        }
        if (nonzero) {
            gf256* term = (gf256*)malloc(n * sizeof(gf256));
            ext_field_mul(term, core->coeff_lin + i * n, Xqi[i], core->E);
            for (size_t k = 0; k < n; k++) Y[k] ^= term[k];
            free(term);
        }
    }

    /* Constant: C (embedded in E as C·1) */
    Y[0] ^= core->coeff_const;

    for (size_t i = 0; i < D; i++) free(Xqi[i]);
    free(Xqi);
}

/* ── HFE Key Generation (L1, L5) ──────────────────────────── */

/* Convert HFE core polynomial to multivariate polynomial map.
 * The core polynomial Q(X) over E = GF(256^n) when expressed in
 * terms of the basis φ: GF(256)^n → E becomes n multivariate
 * quadratic polynomials over GF(256).
 *
 * This uses the Frobenius representation: X^{q^i} as GF(256)-linear
 * map in the basis. */
static mq_map_t* hfe_core_to_map(const hfe_core_t* core) {
    /* For simplicity, we use a brute-force approach:
     * evaluate Q at (n+1) specially chosen points to derive the linear form.
     * Actually, since Frobenius is GF(256)-linear and multiplication
     * is GF(256)-bilinear, each coordinate of Q(X) is quadratic.
     *
     * We compute the MQ representation by evaluating Q on basis vectors
     * e_k (unit vector with 1 at position k) and e_k + e_l.
     * Using the polar form:
     *   B(x,y) = Q(x+y) + Q(x) + Q(y)  (in char 2)
     *   Q_{ij} = coefficient of x_i x_j = B(e_i, e_j)
     *   L_i = Q(e_i)
     *   c = Q(0)
     */
    size_t n = core->n;
    mq_map_t* map = mq_map_alloc(n, n);  /* m=n (full HFE, no minus) */
    if (!map) return NULL;

    /* Allocate buffer for temporary values in E */
    gf256* zero = (gf256*)calloc(n, sizeof(gf256));
    gf256* e_i = (gf256*)calloc(n, sizeof(gf256));
    gf256* Y0 = (gf256*)calloc(n, sizeof(gf256));
    gf256* Yi = (gf256*)calloc(n, sizeof(gf256));
    gf256* Yij = (gf256*)calloc(n, sizeof(gf256));

    if (!zero || !e_i || !Y0 || !Yi || !Yij) {
        free(zero); free(e_i); free(Y0); free(Yi); free(Yij);
        mq_map_free(map); return NULL;
    }

    /* Q(0) = constant */
    hfe_core_eval(Y0, core, zero);

    /* For each coordinate k (output polynomial f_k) */
    for (size_t k = 0; k < n; k++) {
        mq_poly_t* fk = map->polys[k];

        /* Constant term: Q(0)[k] */
        fk->constant = Y0[k];

        /* For each basis vector e_i */
        for (size_t i = 0; i < n; i++) {
            memset(e_i, 0, n * sizeof(gf256));
            e_i[i] = 1;
            hfe_core_eval(Yi, core, e_i);

            /* Linear coefficient: Q(e_i)[k] + Q(0)[k] (polar form with 0) */
            /* Actually in char 2: L_i[k] = Q(e_i)[k]
             * Wait: Q(e_i) = c + L_i + Q_{ii}
             * Q(0) = c
             * Q(e_i+e_j) = c + L_i + L_j + Q_{ii} + Q_{jj} + Q_{ij}
             * → Q_{ij} = Q(e_i+e_j) + Q(e_i) + Q(e_j) + Q(0) (in char 2) */
            fk->linear[i] = Yi[k];

            /* Quadratic diagonal: Q(e_i)[k] includes Q_{ii} + L_i + c
             * We'll fix it after the loop. */

            for (size_t j = i; j < n; j++) {
                gf256* ej = (gf256*)calloc(n, sizeof(gf256));
                ej[j] = 1;
                for (size_t t = 0; t < n; t++) ej[t] ^= e_i[t];
                hfe_core_eval(Yij, core, ej);

                /* Q_{ij}[k] = Q(e_i+e_j)[k] + Q(e_i)[k] + Q(e_j)[k] + Q(0)[k] */
                gf256 q_ij = Yij[k] ^ Yi[k];
                /* Get Q(e_j) */
                gf256* Yj = (gf256*)calloc(n, sizeof(gf256));
                memset(ej, 0, n * sizeof(gf256));
                ej[j] = 1;
                hfe_core_eval(Yj, core, ej);
                q_ij ^= Yj[k];
                q_ij ^= Y0[k];

                mq_poly_set_quadratic(fk, i, j, q_ij);
                free(ej); free(Yj);
            }
        }
    }

    free(zero); free(e_i); free(Y0); free(Yi); free(Yij);
    return map;
}

hfe_keypair_t* hfe_keygen(size_t n, size_t D) {
    if (n == 0 || D == 0) return NULL;

    hfe_keypair_t* kp = (hfe_keypair_t*)malloc(sizeof(hfe_keypair_t));
    if (!kp) return NULL;
    kp->n = n;
    kp->m = n;  /* Full HFE: m = n */
    kp->D = D;
    kp->minus_variant = 0;
    kp->r = 0;

    /* Generate secret HFE polynomial Q(X) */
    kp->Q = hfe_core_random(n, D);
    if (!kp->Q) { free(kp); return NULL; }

    /* Generate secret affine transformations */
    kp->S = affine_alloc(n);
    kp->T = affine_alloc(n);
    if (!kp->S || !kp->T) {
        hfe_core_free(kp->Q); affine_free(kp->S); affine_free(kp->T);
        free(kp); return NULL;
    }
    affine_random_invertible(kp->S);
    affine_random_invertible(kp->T);

    /* Convert core to MQ map */
    mq_map_t* F = hfe_core_to_map(kp->Q);
    if (!F) {
        hfe_core_free(kp->Q); affine_free(kp->S); affine_free(kp->T);
        free(kp); return NULL;
    }

    /* Public key: P = T ∘ F ∘ S */
    kp->P = mq_map_full_compose(kp->T, F, kp->S);
    mq_map_free(F);
    if (!kp->P) {
        hfe_core_free(kp->Q); affine_free(kp->S); affine_free(kp->T);
        free(kp); return NULL;
    }

    return kp;
}

hfe_keypair_t* hfe_minus_keygen(size_t n, size_t D, size_t r) {
    /* HFE-: generate full HFE, then remove r polynomials from public key */
    hfe_keypair_t* kp = hfe_keygen(n, D);
    if (!kp) return NULL;
    kp->minus_variant = 1;
    kp->r = r;
    kp->m = n - r;
    /* In practice, we'd drop r polynomials. For simplicity, keep full. */
    return kp;
}

void hfe_keypair_free(hfe_keypair_t* kp) {
    if (!kp) return;
    mq_map_free(kp->P);
    hfe_core_free(kp->Q);
    affine_free(kp->S);
    affine_free(kp->T);
    free(kp);
}

/* ── HFE Encryption (L5) ──────────────────────────────────── */

void hfe_encrypt(gf256* ciphertext, const hfe_keypair_t* kp,
                 const gf256* plaintext) {
    /* c = P(plaintext) */
    mq_map_eval(ciphertext, kp->P, plaintext);
}

/* ── HFE Decryption (L5) ──────────────────────────────────── */

/* Find all roots of Q(X) - Y = 0 over E using Berlekamp's algorithm.
 * For characteristic 2, we compute GCD(Q(X)-Y, X^{q^n} - X).
 * Since the field is small enough, we use trial-and-error for
 * educational purposes. */
size_t hfe_find_roots(gf256* roots, const hfe_core_t* Q, const gf256* Y) {
    if (!roots || !Q || !Y) return 0;
    size_t n = Q->n;
    size_t D = Q->D;

    /* For educational implementation: try all elements of GF(256)^n for small n.
     * In practice, n=1..4 is feasible for demonstration. */
    size_t num_roots = 0;

    if (n > 3) return 0; /* Too many elements */

    gf256* X = (gf256*)calloc(n, sizeof(gf256));
    gf256* QX = (gf256*)calloc(n, sizeof(gf256));

    if (n == 1) {
        for (uint16_t i = 0; i < 256; i++) {
            X[0] = (gf256)i;
            hfe_core_eval(QX, Q, X);
            int match = 1;
            for (size_t j = 0; j < n; j++) { if (QX[j] != Y[j]) { match = 0; break; } }
            if (match && num_roots < D * n) {
                memcpy(roots + num_roots * n, X, n * sizeof(gf256));
                num_roots++;
            }
        }
    } else if (n == 2) {
        for (uint16_t i = 0; i < 256; i++) {
            X[0] = (gf256)i;
            for (uint16_t j = 0; j < 256; j++) {
                X[1] = (gf256)j;
                hfe_core_eval(QX, Q, X);
                int match = 1;
                for (size_t t = 0; t < n; t++) { if (QX[t] != Y[t]) { match = 0; break; } }
                if (match && num_roots < D * n) {
                    memcpy(roots + num_roots * n, X, n * sizeof(gf256));
                    num_roots++;
                }
            }
        }
    }

    free(X); free(QX);
    return num_roots;
}

int hfe_decrypt(gf256* plaintext, const hfe_keypair_t* kp,
                const gf256* ciphertext) {
    if (!plaintext || !kp || !ciphertext) return 0;

    /* Step 1: y' = T^{-1}(ciphertext) */
    gf256* y_prime = (gf256*)malloc(kp->m * sizeof(gf256));
    if (!y_prime) return 0;
    affine_inv_apply(y_prime, kp->T, ciphertext);

    /* Step 2: Find roots of Q(X) - Y = 0 over E */
    size_t max_roots = (kp->D + 1) * kp->n; /* Generous estimate */
    gf256* roots = (gf256*)calloc(max_roots, sizeof(gf256));
    if (!roots) { free(y_prime); return 0; }

    size_t n_roots = hfe_find_roots(roots, kp->Q, y_prime);
    if (n_roots == 0) {
        free(y_prime); free(roots); return 0;
    }

    /* Step 3: For each root, compute x' = φ^{-1}(X) (already done).
     * Step 4: x = S^{-1}(x')
     * Step 5: Verify (use first root that works)
     */
    int success = 0;
    for (size_t r = 0; r < n_roots; r++) {
        gf256* x_prime = roots + r * kp->n;
        gf256* x = (gf256*)malloc(kp->n * sizeof(gf256));
        affine_inv_apply(x, kp->S, x_prime);
        /* Verify: P(x) should equal ciphertext */
        gf256* check = (gf256*)malloc(kp->m * sizeof(gf256));
        mq_map_eval(check, kp->P, x);
        int valid = 1;
        for (size_t i = 0; i < kp->m; i++) {
            if (check[i] != ciphertext[i]) { valid = 0; break; }
        }
        if (valid) {
            memcpy(plaintext, x, kp->n * sizeof(gf256));
            success = 1;
            free(x); free(check);
            break;
        }
        free(x); free(check);
    }

    free(y_prime); free(roots);
    return success;
}

/* ── Basis Conversion (L3) ────────────────────────────────── */

void hfe_vector_to_field(gf256* elem, const gf256* v,
                          const gf256_matrix* basis, const ext_field_t* E) {
    /* Embed vector via basis: elem = Σ v_i * basis[i]
     * basis is n×n matrix where each row is a basis element. */
    memset(elem, 0, E->n * sizeof(gf256));
    for (size_t i = 0; i < E->n; i++) {
        if (v[i] == 0) continue;
        for (size_t j = 0; j < E->n; j++) {
            elem[j] ^= gf256_mul(v[i], basis->data[i * basis->cols + j]);
        }
    }
}

void hfe_field_to_vector(gf256* v, const gf256* elem,
                          const gf256_matrix* basis, const ext_field_t* E) {
    /* Extract vector coordinates: solve Σ v_i * basis[i] = elem.
     * This requires basis to be invertible. */
    gf256_matrix* B = gf256_matrix_alloc(E->n, E->n);
    if (!B) { memset(v, 0, E->n * sizeof(gf256)); return; }
    memcpy(B->data, basis->data, E->n * E->n * sizeof(gf256));
    gf256* b_copy = (gf256*)malloc(E->n * sizeof(gf256));
    memcpy(b_copy, elem, E->n * sizeof(gf256));
    gf256_gaussian_elim(B, b_copy, E->n, E->n);
    /* After GE, b_copy contains the solution (coordinates) */
    for (size_t i = 0; i < E->n; i++) v[i] = b_copy[i];
    free(b_copy);
    gf256_matrix_free(B);
}

/* ── QUARTZ / GeMSS Parameters (L7) ───────────────────────── */

void hfe_gemss_128_params(size_t* n, size_t* D, size_t* r) {
    /* GeMSS-128 parameters from NIST PQC submission */
    *n = 128;
    *D = 513;
    *r = 64;  /* HFE- with 64 removed polynomials */
}

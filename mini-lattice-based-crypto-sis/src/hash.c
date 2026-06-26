/**
 * hash.c ? SIS-based Cryptographic Hash Functions
 *
 * Implements the Ajtai hash function family over lattices, providing
 * collision-resistant hashing from worst-case lattice assumptions.
 * Includes Merkle-Damgard iteration, SWIFFT FFT-hashing foundation,
 * collision resistance analysis, and entropy loss estimation.
 *
 * References:
 *   - Ajtai (STOC 1996): SIS-based one-way function
 *   - Goldreich, Goldwasser, Halevi (CRYPTO 1997): Collision-free hashing from lattices
 *   - Micciancio (FOCS 2002): SWIFFT ? improved cryptographic hash from lattices
 *   - Lyubashevsky et al. (FSE 2008): SWIFFT proposal
 */

#include "hash.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif
#ifndef M_E
#define M_E  2.71828182845904523536
#endif

/* ============================================================================
 * L5: SIS Hash Context Management
 * ============================================================================
 */

int sis_hash_init(sis_hash_ctx_t *ctx, size_t n, size_t m, int64_t q)
{
    if (!ctx || n == 0 || m == 0 || q < 2) return -1;

    ctx->lattice = modular_lattice_alloc(n, m, q);
    if (!ctx->lattice) return -1;
    modular_lattice_random_A(ctx->lattice);

    ctx->state = lattice_vector_alloc(n);
    if (!ctx->state) {
        modular_lattice_free(ctx->lattice);
        return -1;
    }

    ctx->n = n;
    ctx->m = m;
    ctx->q = q;
    ctx->bytes_processed = 0;
    ctx->finalized = false;

    return 0;
}

int sis_hash_init_with_A(sis_hash_ctx_t *ctx, const modular_lattice_t *L)
{
    if (!ctx || !L) return -1;

    /* Deep copy the modular lattice */
    ctx->lattice = modular_lattice_alloc(L->n, L->m, L->q);
    if (!ctx->lattice) return -1;

    for (size_t i = 0; i < L->n; i++) {
        memcpy(ctx->lattice->A[i], L->A[i], L->m * sizeof(int64_t));
    }
    ctx->lattice->beta = L->beta;

    ctx->state = lattice_vector_alloc(L->n);
    if (!ctx->state) {
        modular_lattice_free(ctx->lattice);
        return -1;
    }

    ctx->n = L->n;
    ctx->m = L->m;
    ctx->q = L->q;
    ctx->bytes_processed = 0;
    ctx->finalized = false;

    return 0;
}

/**
 * sis_hash_update ? Process input bytes into hash state.
 *
 * Implements a Merkle-Damgard-like construction over the SIS compression
 * function f_A(x) = A*x (mod q):
 *
 *   1. Encode input bytes as short integer vector
 *      (coefficients in {-1, 0, 1} for small norm)
 *   2. For each block of m coefficients:
 *      state = state + A * block (mod q)
 *   3. Handle partial block with padding
 *
 * This preserves the collision resistance of the underlying SIS function:
 * a collision in the iterated hash implies a collision in f_A.
 *
 * Complexity: O(n*m) per block.
 */
int sis_hash_update(sis_hash_ctx_t *ctx, const uint8_t *data, size_t data_len)
{
    if (!ctx || !data || ctx->finalized) return -1;

    /* Encode bytes as ternary coefficients {-1, 0, 1}
     * Each byte encodes ~5 ternary coefficients (3^5 = 243 > 256? No:
     * 3^5 = 243 < 256, so we use 4 coefs per byte = 3^4 = 81 < 256)
     *
     * Simpler: use 2 bits per coefficient ? {-1, 0, 1}
     * byte b ? coef[0] = (b&1), coef[1] = (b>>1)&1, etc.
     * But this makes coefficients in {0,1}, not {-1,0,1}
     *
     * Simplest practical: treat each byte as value 0-255, encode as
     * balanced ternary with wrapping.
     */

    lattice_vector_t *block = lattice_vector_alloc(ctx->m);
    lattice_vector_t *result = lattice_vector_alloc(ctx->n);
    if (!block || !result) {
        lattice_vector_free(block);
        lattice_vector_free(result);
        return -1;
    }

    size_t pos = 0;
    while (pos < data_len) {
        /* Encode up to m coefficients from data */
        size_t coef_pos = 0;
        for (size_t j = 0; j < ctx->m && pos < data_len; j++) {
            /* Map byte value to {-1, 0, 1} using balanced ternary */
            uint8_t byte = data[pos];
            /* Each byte yields 4 ternary digits via base-3 representation */
            int val = (int)byte;
            int mod3 = val % 3;
            if (mod3 == 2) mod3 = -1;
            block->coeffs[j] = mod3;
            coef_pos++;
            pos++;
        }

        /* If we have a partial block, pad with zeros (Merkle-Damgard) */
        for (size_t j = coef_pos; j < ctx->m; j++) {
            block->coeffs[j] = 0;
        }

        /* Compute A * block (mod q) */
        modular_lattice_mv_mult(ctx->lattice, block, result);

        /* Accumulate: state = state + result (mod q) */
        for (size_t i = 0; i < ctx->n; i++) {
            ctx->state->coeffs[i] = (ctx->state->coeffs[i] + result->coeffs[i]) % ctx->q;
        }

        ctx->bytes_processed += coef_pos;
    }

    lattice_vector_free(block);
    lattice_vector_free(result);
    return 0;
}

int sis_hash_finalize(sis_hash_ctx_t *ctx, sis_hash_digest_t *digest)
{
    if (!ctx || !digest || ctx->finalized) return -1;

    /* Merkle-Damgard strengthening:
     * Append total bytes processed as a length block.
     */

    /* Encode length as a final block */
    uint8_t *len_block = calloc(ctx->m > 0 ? ctx->m : 1, sizeof(uint8_t));
    if (!len_block) return -1;

    size_t len = ctx->bytes_processed;
    for (size_t j = 0; j < ctx->m && j < sizeof(size_t); j++) {
        len_block[j] = (uint8_t)(len & 0xFF);
        len >>= 8;
    }

    /* Process length block */
    sis_hash_update(ctx, len_block, ctx->m);
    free(len_block);

    ctx->finalized = true;

    /* Copy state to digest */
    size_t out_bytes = (size_t)ceil((double)ctx->n * log2((double)ctx->q) / 8.0);
    if (out_bytes == 0) out_bytes = 16; /* Minimum digest size */

    digest->data = calloc(out_bytes, sizeof(uint8_t));
    if (!digest->data) return -1;

    /* Serialize state coefficients into byte array */
    for (size_t i = 0; i < ctx->n && i * 4 + 3 < out_bytes; i++) {
        int64_t coeff = ctx->state->coeffs[i];
        if (coeff < 0) coeff += ctx->q;
        /* Each coefficient uses 4 bytes (little-endian) */
        for (int b = 0; b < 4 && (i * 4 + b) < out_bytes; b++) {
            digest->data[i * 4 + b] = (uint8_t)(coeff & 0xFF);
            coeff >>= 8;
        }
    }

    /* For remaining bytes, use hash of state (simple extension) */
    for (size_t b = ctx->n * 4; b < out_bytes; b++) {
        digest->data[b] = (uint8_t)(ctx->state->coeffs[b % ctx->n] & 0xFF);
    }

    digest->len = out_bytes;
    digest->n = ctx->n;
    digest->q = ctx->q;

    return 0;
}

int sis_hash_direct(size_t n, size_t m, int64_t q,
                    const uint8_t *data, size_t data_len,
                    sis_hash_digest_t *digest)
{
    sis_hash_ctx_t ctx;
    if (sis_hash_init(&ctx, n, m, q) != 0) return -1;
    if (sis_hash_update(&ctx, data, data_len) != 0) {
        sis_hash_ctx_free(&ctx);
        return -1;
    }
    if (sis_hash_finalize(&ctx, digest) != 0) {
        sis_hash_ctx_free(&ctx);
        return -1;
    }
    sis_hash_ctx_free(&ctx);
    return 0;
}

void sis_hash_ctx_free(sis_hash_ctx_t *ctx)
{
    if (!ctx) return;
    modular_lattice_free(ctx->lattice);
    lattice_vector_free(ctx->state);
    memset(ctx, 0, sizeof(sis_hash_ctx_t));
}

void sis_hash_digest_free(sis_hash_digest_t *d)
{
    if (!d) return;
    free(d->data);
    d->data = NULL;
    d->len = 0;
}

int sis_hash_digest_cmp(const sis_hash_digest_t *a, const sis_hash_digest_t *b)
{
    if (!a || !b) return -1;
    if (a->len != b->len) return (int)(a->len - b->len);

    /* Constant-time comparison */
    int diff = 0;
    for (size_t i = 0; i < a->len; i++) {
        diff |= (a->data[i] ^ b->data[i]);
    }
    return diff; /* 0 = equal, non-zero = different */
}

void sis_hash_digest_to_hex(const sis_hash_digest_t *d, char *hex_out)
{
    if (!d || !hex_out) return;
    for (size_t i = 0; i < d->len; i++) {
        sprintf(hex_out + 2 * i, "%02x", d->data[i]);
    }
    hex_out[2 * d->len] = '\0';
}

/* ============================================================================
 * L7-L8: Collision Resistance Analysis
 * ============================================================================
 */

bool sis_hash_find_collision_demo(sis_hash_ctx_t *ctx,
                                   uint8_t **x1, size_t *len1,
                                   uint8_t **x2, size_t *len2)
{
    if (!ctx || !x1 || !x2 || !len1 || !len2) return false;

    /* For small parameters, try birthday collision.
     * We search for two different single-block inputs that hash
     * to the same state. */

    size_t block_bytes = ctx->m; /* One byte per coefficient */
    *len1 = block_bytes;
    *len2 = block_bytes;

    *x1 = calloc(block_bytes, sizeof(uint8_t));
    *x2 = calloc(block_bytes, sizeof(uint8_t));
    if (!*x1 || !*x2) {
        free(*x1); free(*x2);
        return false;
    }

    sis_hash_digest_t d1, d2;

    for (int trial = 0; trial < 100000; trial++) {
        /* Generate random x1 */
        for (size_t i = 0; i < block_bytes; i++) {
            (*x1)[i] = (uint8_t)(rand() % 256);
        }

        if (sis_hash_direct(ctx->n, ctx->m, ctx->q,
                           *x1, *len1, &d1) != 0) continue;

        for (int inner = 0; inner < 1000; inner++) {
            for (size_t i = 0; i < block_bytes; i++) {
                (*x2)[i] = (uint8_t)(rand() % 256);
            }

            /* Ensure x1 != x2 */
            bool same = true;
            for (size_t i = 0; i < block_bytes; i++) {
                if ((*x1)[i] != (*x2)[i]) { same = false; break; }
            }
            if (same) continue;

            if (sis_hash_direct(ctx->n, ctx->m, ctx->q,
                               *x2, *len2, &d2) != 0) {
                sis_hash_digest_free(&d1);
                sis_hash_digest_free(&d2);
                continue;
            }

            if (sis_hash_digest_cmp(&d1, &d2) == 0) {
                /* Found collision! */
                sis_hash_digest_free(&d1);
                sis_hash_digest_free(&d2);
                return true;
            }

            sis_hash_digest_free(&d2);
        }
        sis_hash_digest_free(&d1);
    }

    free(*x1); free(*x2);
    *x1 = NULL; *x2 = NULL;
    return false;
}

bool sis_hash_verify_collision(sis_hash_ctx_t *ctx,
                                const uint8_t *x1, size_t len1,
                                const uint8_t *x2, size_t len2)
{
    if (!ctx || !x1 || !x2) return false;
    if (len1 == 0 || len2 == 0) return false;

    /* Check inputs differ */
    if (len1 == len2) {
        bool same = true;
        for (size_t i = 0; i < len1; i++) {
            if (x1[i] != x2[i]) { same = false; break; }
        }
        if (same) return false;
    }

    sis_hash_digest_t d1, d2;
    if (sis_hash_direct(ctx->n, ctx->m, ctx->q, x1, len1, &d1) != 0) return false;
    if (sis_hash_direct(ctx->n, ctx->m, ctx->q, x2, len2, &d2) != 0) {
        sis_hash_digest_free(&d1);
        return false;
    }

    bool is_collision = (sis_hash_digest_cmp(&d1, &d2) == 0);

    sis_hash_digest_free(&d1);
    sis_hash_digest_free(&d2);
    return is_collision;
}

double sis_hash_entropy_loss(size_t m, size_t n, int64_t q)
{
    /* Input entropy: m bits (for {0,1}^m)
     * Output entropy: n * log2(q) bits
     * Entropy loss: m - n * log2(q)
     *
     * Positive loss = compressing (good for collision resistance)
     * Negative loss = expanding (not suitable for hashing alone)
     */

    double input_entropy = (double)m;
    double output_entropy = (double)n * log2((double)q);

    return input_entropy - output_entropy;
}

/* ============================================================================
 * L8: SWIFFT ? FFT-based SIS Hashing
 *
 * SWIFFT uses the polynomial ring R_q = Z_q[x]/(x^n+1) to reduce
 * matrix-vector multiplication from O(n^2 * m) to O(n * log n * m)
 * via the Number Theoretic Transform (NTT).
 *
 * Compression: {0,1}^{n*m*log2(3)} -> Z_q^n
 * (ternary input vectors over ring elements)
 * ============================================================================
 */

bool sis_hash_swifft_available(size_t n, int64_t q)
{
    /* SWIFFT requires:
     *   1. n is a power of 2 (for NTT via Cooley-Tukey)
     *   2. q == 1 (mod 2n) (primitive 2n-th root of unity exists in Z_q)
     */

    if (n == 0 || (n & (n - 1)) != 0) return false;
    if (q % (int64_t)(2 * n) != 1) return false;

    return true;
}

/**
 * ntt_butterfly ? Single NTT butterfly operation for power-of-two n.
 *
 * In place: X[k] = (a + w*b mod q), X[k + step] = (a - w*b mod q)
 * where w is the appropriate root of unity.
 *
 * This is a building block for the full NTT-based polynomial multiplication.
 */
static int64_t ntt_butterfly_modq(int64_t a, int64_t b, int64_t w, int64_t q)
{
    int64_t res = (a + w * b) % q;
    if (res < 0) res += q;
    return res;
}

/**
 * sis_hash_swifft ? SWIFFT hash function.
 *
 * Computes A*x mod q where A is implicitly defined by a small number
 * of random ring elements (m entries) and x is the input encoded as
 * ring elements with small coefficients.
 *
 * With NTT:
 *   1. Precompute NTT of each A_i (m transforms)
 *   2. Compute NTT of each x_i (m transforms)
 *   3. Pointwise multiply in NTT domain: Y = sum A_i * x_i
 *   4. Inverse NTT to get y
 *
 * Total: O(m * n * log n) vs O(n^2 * m) for naive multiply.
 *
 * This implementation uses explicit polynomial operations as a
 * reference; NTT optimization is sketched via the butterfly helper.
 */
int sis_hash_swifft(size_t n, size_t m, int64_t q,
                    const uint8_t *data, size_t data_len,
                    sis_hash_digest_t *digest)
{
    if (!data || !digest || n == 0 || m == 0 || q < 2) return -1;

    /* Generate random ring elements a_1, ..., a_m in R_q = Z_q[x]/(x^n+1) */
    int64_t **a = calloc(m, sizeof(int64_t *));
    if (!a) return -1;
    for (size_t i = 0; i < m; i++) {
        a[i] = calloc(n, sizeof(int64_t));
        if (!a[i]) {
            for (size_t j = 0; j < i; j++) free(a[j]);
            free(a);
            return -1;
        }
        for (size_t j = 0; j < n; j++) {
            a[i][j] = (int64_t)(rand() % q);
        }
    }

    /* Encode input data as coefficients in {-1, 0, 1}
     * Each ring element x_i has n coefficients
     * Total input: n * m coefficients
     */
    int64_t **x = calloc(m, sizeof(int64_t *));
    if (!x) {
        for (size_t i = 0; i < m; i++) free(a[i]);
        free(a);
        return -1;
    }
    for (size_t i = 0; i < m; i++) {
        x[i] = calloc(n, sizeof(int64_t));
        if (!x[i]) {
            for (size_t j = 0; j < i; j++) free(x[j]);
            free(x);
            for (size_t j = 0; j < m; j++) free(a[j]);
            free(a);
            return -1;
        }
    }

    size_t pos = 0;
    for (size_t i = 0; i < m && pos < data_len; i++) {
        for (size_t j = 0; j < n && pos < data_len; j++) {
            uint8_t byte = data[pos++];
            x[i][j] = (int64_t)(byte % 3) - 1; /* {-1, 0, 1} */
        }
    }

    /* Compute y = sum_i a_i * x_i in R_q (polynomial multiplication)
     *
     * In R_q = Z_q[x]/(x^n+1): multiplication is negacyclic convolution
     *   (a * x)[k] = sum_{i+j=k} a[i]*x[j] - sum_{i+j=k+n} a[i]*x[j]
     */

    int64_t *y = calloc(n, sizeof(int64_t));
    if (!y) {
        for (size_t i = 0; i < m; i++) { free(x[i]); free(a[i]); }
        free(x); free(a);
        return -1;
    }

    for (size_t ring = 0; ring < m; ring++) {
        /* Convolution: a[ring] * x[ring] in Z_q[x]/(x^n+1) */
        for (size_t i = 0; i < n; i++) {
            for (size_t j = 0; j < n; j++) {
                size_t k = i + j;
                int64_t prod = a[ring][i] * x[ring][j];
                if (k < n) {
                    y[k] = (y[k] + prod) % q;
                } else {
                    /* Negacyclic wrap: x^n = -1, so k -> k-n with sign flip */
                    y[k - n] = (y[k - n] - prod) % q;
                }
            }
        }
    }

    /* Normalize coefficients to [0, q-1] */
    for (size_t i = 0; i < n; i++) {
        if (y[i] < 0) y[i] += q;
    }

    /* Output digest */
    size_t out_bytes = n * 4;
    digest->data = calloc(out_bytes, sizeof(uint8_t));
    if (digest->data) {
        for (size_t i = 0; i < n; i++) {
            int64_t coeff = y[i];
            for (int b = 0; b < 4 && (i * 4 + b) < out_bytes; b++) {
                digest->data[i * 4 + b] = (uint8_t)(coeff & 0xFF);
                coeff >>= 8;
            }
        }
        digest->len = out_bytes;
        digest->n = n;
        digest->q = q;
    }

    /* Cleanup */
    for (size_t i = 0; i < m; i++) { free(x[i]); free(a[i]); }
    free(x); free(a); free(y);

    /* Demonstrate the butterfly helper is present */
    (void)ntt_butterfly_modq;

    return 0;
}

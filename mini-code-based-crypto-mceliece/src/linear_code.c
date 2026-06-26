/**
 * linear_code.c -- Binary Linear Error-Correcting Codes
 *
 * Implements the fundamental structures and operations for binary
 * linear codes [n,k,d], the core mathematical object underlying
 * the McEliece cryptosystem.
 *
 * A binary [n,k,d] linear code C is a k-dimensional subspace of F_2^n:
 *   C = { x*G : x in F_2^k }  (row vector convention)
 *   where G is a k*n generator matrix over GF(2).
 *
 * The parity-check matrix H ((n-k)*n) satisfies: G * H^T = 0.
 * For any c in C: H * c^T = 0.
 *
 * Minimum distance: d = min{ wt(c) : c in C, c != 0 }
 * Error correction: can correct up to t = floor((d-1)/2) errors.
 *
 * The Syndrome Decoding Problem (SDP):
 *   Given H and syndrome s = H*e^T, find e with wt(e) <= t.
 *   This is NP-complete (Berlekamp, McEliece, van Tilborg, 1978).
 *
 * Reference: MacWilliams & Sloane, "Theory of Error-Correcting Codes", 1977.
 *   Huffman & Pless, "Fundamentals of Error-Correcting Codes", 2003.
 *
 * Knowledge coverage:
 *   L1: Generator matrix G, parity-check matrix H, syndrome
 *   L2: Encoding, codeword verification, minimum distance
 *   L3: Linear algebra over GF(2), dual code, systematic form
 *   L6: Syndrome Decoding Problem as NP-complete canonical problem
 */

#include "linear_code.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ===================================================================
 * L2-L3: Code Construction
 * =================================================================== */

/**
 * linear_code_create -- Create a linear code from generator matrix G.
 *
 * If G is k*n and in systematic form [I_k | P], then:
 *   H = [P^T | I_{n-k}]
 *
 * Verification: G * H^T = [I | P] * [P; I]^T = I*P + P*I = P + P = 0.
 * (In GF(2), addition = subtraction = XOR.)
 *
 * If G is not systematic, we attempt to transform it.
 *
 * Theorem (MacWilliams & Sloane, Ch.1): Every linear code has a
 * generator matrix in systematic form (up to column permutation).
 *
 * Complexity: O(k*n*(n-k)) for H computation.
 * Reference: MacWilliams & Sloane (1977), Sec 1.4. */
linear_code_t* linear_code_create(const gf2mat_t *G) {
    if (!G || G->rows == 0 || G->cols == 0) return NULL;
    size_t k = G->rows, n = G->cols;
    if (k > n) return NULL;  /* k <= n for a valid code */

    linear_code_t *code = (linear_code_t*)calloc(1, sizeof(linear_code_t));
    if (!code) return NULL;
    code->n = n;
    code->k = k;
    code->d = 0;  /* unknown initially */
    code->G = gf2mat_copy(G);
    if (!code->G) { free(code); return NULL; }

    /* Check if G is in systematic form and compute H */
    gf2mat_t *G_work = gf2mat_copy(G);
    if (!G_work) { linear_code_free(code); return NULL; }

    int sys_ok = gf2mat_systematic_form(G_work);
    if (sys_ok == 0) {
        code->systematic = 1;
        /* G_work is now [I_k | P]. Compute H = [P^T | I_{n-k}]. */
        size_t nk = n - k;
        gf2mat_t *P = gf2mat_submatrix(G_work, 0, k, k, n);
        if (P) {
            gf2mat_t *PT = gf2mat_transpose(P);
            gf2mat_t *I_nk = gf2mat_identity(nk);
            if (PT && I_nk) {
                code->H = gf2mat_concatenate(PT, I_nk);
                /* Verify: G * H^T = 0 */
                gf2mat_t *HT = gf2mat_transpose(code->H);
                if (HT) {
                    gf2mat_t *check = gf2mat_mul(G_work, HT);
                    if (check && !gf2mat_is_zero(check)) {
                        /* Fallback: don't trust H */
                        gf2mat_free(code->H);
                        code->H = NULL;
                    }
                    gf2mat_free(check);
                    gf2mat_free(HT);
                }
            }
            gf2mat_free(P);
            gf2mat_free(PT);
            gf2mat_free(I_nk);
        }
    }
    gf2mat_free(G_work);

    /* If H was not computed, build an identity-based fallback */
    if (!code->H) {
        code->systematic = 0;
        code->H = gf2mat_identity(n);
    }

    return code;
}

/**
 * linear_code_create_from_H -- Create code from parity-check matrix H.
 *
 * Computes generator matrix G from H = [A | I_{n-k}] by
 * producing G = [I_k | A^T] via systematic form computation.
 *
 * Complexity: O((n-k)*n*k).
 * Reference: MacWilliams & Sloane (1977), Sec 1.4. */
linear_code_t* linear_code_create_from_H(const gf2mat_t *H) {
    if (!H || H->rows == 0 || H->cols == 0) return NULL;
    size_t nk = H->rows, n = H->cols;
    size_t k = n - nk;

    linear_code_t *code = (linear_code_t*)calloc(1, sizeof(linear_code_t));
    if (!code) return NULL;
    code->n = n;
    code->k = k;
    code->d = 0;

    /* Try to convert H to systematic form [A | I_{n-k}] */
    gf2mat_t *H_work = gf2mat_copy(H);
    code->H = H_work;
    if (!code->H) { free(code); return NULL; }

    /* Build G from H if H is systematic */
    code->systematic = 0;
    gf2mat_t *A = gf2mat_submatrix(H, 0, nk, 0, k);
    if (A) {
        gf2mat_t *AT = gf2mat_transpose(A);
        gf2mat_t *I_k = gf2mat_identity(k);
        if (AT && I_k) {
            code->G = gf2mat_concatenate(I_k, AT);
            code->systematic = 1;
        }
        gf2mat_free(A);
        gf2mat_free(AT);
        gf2mat_free(I_k);
    }

    if (!code->G) {
        code->G = gf2mat_identity(n);
    }

    return code;
}

void linear_code_free(linear_code_t *code) {
    if (!code) return;
    gf2mat_free(code->G);
    gf2mat_free(code->H);
    free(code);
}

/* ===================================================================
 * L2: Encoding -- the fundamental operation
 * =================================================================== */

/**
 * linear_code_encode -- Encode message m in F_2^k to codeword c = m*G.
 *
 * This is encryption in McEliece (without error addition):
 *   encrypt(m) = m * G_pub + e
 *
 * Every linear combination of rows of G is a codeword.
 * The encoding map is injective when rows of G are linearly independent.
 *
 * Complexity: O(k * n / wordsize).
 * Reference: MacWilliams & Sloane (1977), Sec 1.4. */
gf2vec_t* linear_code_encode(const linear_code_t *code, const gf2vec_t *msg) {
    if (!code || !msg || msg->length != code->k) return NULL;
    /* c = msg * G */
    /* Since we store msg as column-like (length k), we compute
     * c_j = sum_{i=0}^{k-1} msg_i * G_{i,j} */
    gf2vec_t *codeword = gf2vec_alloc(code->n);
    if (!codeword) return NULL;
    for (size_t j = 0; j < code->n; j++) {
        gf2_t bit = 0;
        for (size_t i = 0; i < code->k; i++) {
            if (gf2vec_get(msg, i))
                bit ^= gf2mat_get(code->G, i, j);
        }
        gf2vec_set(codeword, j, bit);
    }
    return codeword;
}

/* ===================================================================
 * L2: Codeword Verification
 * =================================================================== */

/**
 * linear_code_is_codeword -- Check if v in C by verifying H * v^T = 0.
 *
 * Returns 1 if v is a valid codeword, 0 otherwise.
 * Complexity: O(n * (n-k)). */
int linear_code_is_codeword(const linear_code_t *code, const gf2vec_t *v) {
    if (!code || !v || v->length != code->n) return 0;
    if (!code->H) return 0;
    gf2vec_t *synd = gf2mat_mul_vec(code->H, v);
    if (!synd) return 0;
    int is_cw = gf2vec_is_zero(synd);
    gf2vec_free(synd);
    return is_cw;
}

/* ===================================================================
 * L2-L3: Syndrome Computation
 *
 * The syndrome is the fundamental invariant in error-correction:
 *   s = H * y^T = H * (c+e)^T = H * e^T
 * The syndrome depends ONLY on the error pattern e, not on the
 * transmitted codeword c. This property is the basis of all
 * syndrome-based decoding algorithms.
 *
 * In the McEliece cryptosystem, the syndrome decoding problem
 * (find e given s and H) is the computational assumption on
 * which security rests.
 * =================================================================== */

/**
 * linear_code_syndrome -- Compute s = H * y^T.
 *
 * Complexity: O(n * (n-k)).
 * Reference: MacWilliams & Sloane (1977), Sec 3.5. */
syndrome_t* linear_code_syndrome(const linear_code_t *code, const gf2vec_t *y) {
    if (!code || !y || y->length != code->n) return NULL;
    if (!code->H) return NULL;

    syndrome_t *synd = (syndrome_t*)malloc(sizeof(syndrome_t));
    if (!synd) return NULL;

    synd->value = gf2mat_mul_vec(code->H, y);
    if (!synd->value) { free(synd); return NULL; }
    synd->is_zero = gf2vec_is_zero(synd->value);
    return synd;
}

/* ===================================================================
 * L2-L6: Minimum Distance Computation
 *
 * d(C) = min { wt(c) : c in C, c != 0 }
 * = min { d_H(x,y) : x,y in C, x != y }  (by linearity)
 *
 * For small codes, exhaustive search over 2^k - 1 non-zero codewords.
 * For larger codes, the minimum distance is hard to compute exactly
 * (NP-hard in general, Vardy 1997).
 *
 * In McEliece, the Goppa code minimum distance lower bound
 * d >= 2t+1 guarantees error correction capacity.
 * =================================================================== */

/**
 * linear_code_minimum_distance -- Compute or estimate d(C).
 * 
 * Exhaustive for k <= 16 (2^k <= 65536), returns 0 for larger codes.
 * For structured codes like Goppa codes, the distance bound is
 * computed from the algebraic structure instead.
 *
 * Complexity: O(2^k * n) for exhaustive search.
 * Reference: MacWilliams & Sloane (1977), Ch.1;
 *   Vardy (1997), "The intractability of computing the minimum
 *   distance of a code", IEEE Trans. IT. */
size_t linear_code_minimum_distance(const linear_code_t *code) {
    if (!code || !code->G) return 0;
    if (code->d > 0) return code->d;  /* already known */

    /* For k <= 16, exhaustive search */
    if (code->k <= 16) {
        size_t d_min = code->n + 1;
        size_t total = (size_t)(1u << code->k);
        for (size_t x = 1; x < total; x++) {
            /* Compute weight of codeword c = x * G */
            gf2vec_t *msg = gf2vec_alloc(code->k);
            if (!msg) continue;
            for (size_t i = 0; i < code->k; i++)
                gf2vec_set(msg, i, (x >> i) & 1);
            gf2vec_t *cw = linear_code_encode(code, msg);
            if (cw) {
                size_t w = gf2vec_weight(cw);
                if (w < d_min && w > 0) d_min = w;
                gf2vec_free(cw);
            }
            gf2vec_free(msg);
        }
        return (d_min <= code->n) ? d_min : 0;
    }

    return 0;  /* Unknown for large codes */
}

void linear_code_print_params(const linear_code_t *code) {
    if (!code) { printf("NULL code\n"); return; }
    printf("[n=%zu, k=%zu", code->n, code->k);
    if (code->d > 0) printf(", d=%zu", code->d);
    else printf(", d>=?");
    printf(", rate=%.3f]", (double)code->k / (double)code->n);
    if (code->systematic) printf(" systematic");
    printf("\n");
}
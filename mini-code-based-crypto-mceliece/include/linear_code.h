/**
 * linear_code.h ? Binary Linear Error-Correcting Codes
 *
 * Defines the fundamental structures and operations for binary linear
 * codes [n,k,d], the mathematical foundation of the McEliece cryptosystem.
 *
 * A binary linear [n,k,d] code C is a k-dimensional subspace of F_2^n:
 *   C = { xG : x ? F_2^k }  (row vector convention)
 *   where G is a k?n generator matrix over GF(2)
 *
 * The parity-check matrix H ((n-k)?n) satisfies: G H^T = 0.
 * Equivalently: c ? C ? H c^T = 0.
 *
 * Minimum distance: d = min{wt(c) : c ? C, c ? 0}
 * Error correction: can correct up to t = floor((d-1)/2) errors.
 *
 * Reference: MacWilliams & Sloane, "Theory of Error-Correcting Codes", 1977.
 *   Huffman & Pless, "Fundamentals of Error-Correcting Codes", Cambridge, 2003.
 *
 * Knowledge coverage:
 *   L1: Generator matrix, parity-check matrix, syndrome, code parameters
 *   L2: Encoding, decoding problem, minimum distance, linear subspace
 *   L3: Linear algebra over GF(2), dual code, systematic form
 *   L6: Syndrome Decoding Problem (NP-complete)
 */

#ifndef LINEAR_CODE_H
#define LINEAR_CODE_H

#include "gf2.h"
#include <stddef.h>

/* L1: Binary Linear Code descriptor */
typedef struct {
    size_t    n;         /* block length */
    size_t    k;         /* dimension (message length) */
    size_t    d;         /* minimum distance (0 if unknown) */
    int       systematic;/* 1 if G is in systematic form [I_k | P] */
    gf2mat_t *G;         /* k?n generator matrix */
    gf2mat_t *H;         /* (n-k)?n parity-check matrix */
} linear_code_t;

/* L1: Error pattern ? a vector e ? F_2^n where wt(e) = t */
typedef struct {
    gf2vec_t *vector;    /* error positions are 1s */
    size_t    weight;    /* Hamming weight wt(e) */
} error_pattern_t;

/* L1: Syndrome ? s = H y^T = H e^T ? F_2^{n-k} */
typedef struct {
    gf2vec_t *value;     /* syndrome vector of length n-k */
    int       is_zero;   /* s=0 means y is a codeword */
} syndrome_t;

/* ===================================================================
 * L2-L3: Code Construction & Properties
 * =================================================================== */

/**
 * linear_code_create ? Create a linear code from a generator matrix.
 *
 * Computes H in systematic form if G is systematic: H = [-P^T | I_{n-k}] = [P^T | I].
 * (In GF(2), -P^T = P^T since characteristic 2).
 *
 * Complexity: O(k ? n ? (n-k)) for H computation.
 *
 * Theorem: If G = [I_k | P] (systematic), then H = [P^T | I_{n-k}] is a
 * parity-check matrix: G H^T = I_k P + P I_{n-k} = P + P = 0 (mod 2).
 */
linear_code_t* linear_code_create(const gf2mat_t *G);

/**
 * linear_code_create_from_H ? Create from a parity-check matrix.
 *
 * Computes generator matrix G from H in systematic form.
 * Complexity: O((n-k) ? n ? k).
 */
linear_code_t* linear_code_create_from_H(const gf2mat_t *H);

void linear_code_free(linear_code_t *code);

/**
 * linear_code_encode ? Encode a message m ? F_2^k to codeword c = mG ? C.
 *
 * This is the fundamental encoding operation. In McEliece,
 * encoding is encryption (with added errors).
 *
 * Complexity: O(k ? n/wordsize). Reference: MacWilliams & Sloane, ?1.4.
 */
gf2vec_t* linear_code_encode(const linear_code_t *code, const gf2vec_t *msg);

/**
 * linear_code_is_codeword ? Check if v ? C by verifying H v^T = 0.
 *
 * Returns 1 if v is a valid codeword, 0 otherwise.
 * Complexity: O(n ? (n-k)).
 */
int linear_code_is_codeword(const linear_code_t *code, const gf2vec_t *v);

/**
 * linear_code_compute_syndrome ? Compute s = H y^T for a received word y.
 *
 * y = c + e where c ? C is the transmitted codeword and e is error.
 * s = H y^T = H (c+e)^T = H e^T (since H c^T = 0).
 * The syndrome depends only on the error pattern e, not on c.
 *
 * This is the crucial observation for syndrome-based decoding.
 *
 * Complexity: O(n ? (n-k)). Reference: MacWilliams & Sloane, ?3.5.
 */
syndrome_t* linear_code_syndrome(const linear_code_t *code, const gf2vec_t *y);

/**
 * linear_code_minimum_distance ? Compute (or estimate) minimum distance.
 *
 * For small codes, exhaustive search is feasible: O(2^k).
 * For larger codes, returns a lower bound based on code structure.
 *
 * Complexity: O(2^k ? n) exhaustive; O(1) for structured codes.
 */
size_t linear_code_minimum_distance(const linear_code_t *code);

/**
 * linear_code_print_params ? Print code parameters [n,k,d].
 */
void linear_code_print_params(const linear_code_t *code);

#endif /* LINEAR_CODE_H */

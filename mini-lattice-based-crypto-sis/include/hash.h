/**
 * hash.h — SIS-based Cryptographic Hash Functions
 *
 * The Ajtai function f_A(x) = A·x (mod q) is a compressing one-way function
 * that forms the basis for lattice-based hash functions. By extending this
 * to process arbitrary-length inputs, we obtain collision-resistant hash
 * functions whose security reduces to worst-case lattice problems.
 *
 * References:
 *   - Ajtai (STOC 1996): original SIS-based one-way function
 *   - Goldreich, Goldwasser, Halevi (CRYPTO 1997): "Collision-free hashing
 *     from lattice problems"
 *   - Micciancio (FOCS 2002): "Improved cryptographic hash functions from
 *     worst-case lattice assumptions" — SWIFFT
 *   - Lyubashevsky et al. (FSE 2008): "SWIFFT: a modest proposal for FFT hashing"
 *
 * Knowledge Coverage:
 *   L1: SIS-based compression function, collision resistance definition
 *   L2: One-wayness from SIS, collision resistance from SIS
 *   L5: Merkle-Damgård iteration, SWIFFT construction, NTT optimization
 *   L7: Hash function application, post-quantum hashing
 */

#ifndef HASH_H
#define HASH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "lattice.h"
#include "sis.h"

/* ============================================================================
 * L1: SIS-based Compression Function
 * ============================================================================
 *
 * The basic SIS-based compression function:
 *   h_A : {0,1}^m → ℤ_q^n
 *   h_A(x) = A·x (mod q)
 *
 * where A ∈ ℤ_q^(n×m) is the public parameter, and x ∈ {0,1}^m is the input.
 *
 * Compression ratio: m bits → n·log₂(q) bits
 * For collision resistance: m > n·log₂(q)
 *
 * Security:
 *   - One-wayness: finding x from A·x is SIS-hard
 *   - Collision resistance: finding x ≠ x' with A·x = A·x' (mod q)
 *     gives a SIS solution x-x' with ||x-x'|| ≤ 2 (for {0,1} inputs)
 */

/** Output length for SIS hash in bytes (rounded up) */
#define SIS_HASH_OUTPUT_BYTES(n, q) (((n) * 8) / 8)  /* n·log₂(q) bits */

/**
 * SIS hash function context.
 *
 * Maintains the matrix A and internal state for hashing.
 */
typedef struct {
    modular_lattice_t *lattice;  /**< Λ_q^⊥(A), provides matrix A */
    size_t              n;        /**< output dimension */
    size_t              m;        /**< input dimension (block size in coefficients) */
    int64_t             q;        /**< modulus */
    lattice_vector_t   *state;    /**< current hash state (chaining variable) */
    uint64_t            bytes_processed; /**< total bytes hashed */
    bool                finalized; /**< whether hash has been finalized */
} sis_hash_ctx_t;

/**
 * SIS hash digest (output of the hash function).
 */
typedef struct {
    uint8_t  *data;     /**< digest bytes */
    size_t    len;       /**< digest length in bytes */
    size_t    n;         /**< ℤ_q^n output dimension */
    int64_t   q;         /**< modulus */
} sis_hash_digest_t;

/* ============================================================================
 * L5: Hash Function Construction and Operations
 * ============================================================================
 */

/**
 * Initialize a SIS hash context with a random matrix A.
 *
 * The matrix A serves as the public parameter (like the IV in SHA-256).
 * For collision resistance, A must be generated honestly (or be a
 * "nothing-up-my-sleeve" number).
 *
 * @param ctx    Hash context to initialize
 * @param n      Output dimension (security parameter)
 * @param m      Input block size in ℤ_q coefficients
 * @param q      Modulus
 * @return 0 on success
 */
int sis_hash_init(sis_hash_ctx_t *ctx, size_t n, size_t m, int64_t q);

/**
 * Initialize a SIS hash context with a specified matrix A.
 *
 * This allows using a pre-determined public parameter.
 *
 * @param ctx    Hash context
 * @param L      Pre-existing modular lattice with A
 * @return 0 on success
 */
int sis_hash_init_with_A(sis_hash_ctx_t *ctx, const modular_lattice_t *L);

/**
 * Update hash state with input data.
 *
 * Processes arbitrary byte data by encoding it as short vectors
 * (coefficients in {-1, 0, 1} or {0, 1}) and accumulating:
 *   state = state + A·(encode(data_block)) (mod q)
 *
 * This implements a simple Merkle-Damgård-like iteration over
 * the SIS compression function.
 *
 * Complexity: O(n·m) per block.
 *
 * @param ctx      Hash context
 * @param data     Input bytes
 * @param data_len Length of input in bytes
 * @return 0 on success
 */
int sis_hash_update(sis_hash_ctx_t *ctx, const uint8_t *data, size_t data_len);

/**
 * Finalize the hash and produce a digest.
 *
 * Applies padding (Merkle-Damgård strengthening) and outputs the
 * final state as the digest.
 *
 * @param ctx     Hash context
 * @param digest  Output digest (caller frees via sis_hash_digest_free)
 * @return 0 on success
 */
int sis_hash_finalize(sis_hash_ctx_t *ctx, sis_hash_digest_t *digest);

/**
 * One-shot SIS hash function: Hash(data) = digest.
 *
 * Equivalent to init→update→finalize.
 *
 * @param n        Output dimension
 * @param m        Block size
 * @param q        Modulus
 * @param data     Input data
 * @param data_len Input length
 * @param digest   Output digest
 * @return 0 on success
 */
int sis_hash_direct(size_t n, size_t m, int64_t q,
                    const uint8_t *data, size_t data_len,
                    sis_hash_digest_t *digest);

/** Free hash context */
void sis_hash_ctx_free(sis_hash_ctx_t *ctx);

/** Free hash digest */
void sis_hash_digest_free(sis_hash_digest_t *d);

/**
 * Compare two digests for equality (constant-time).
 *
 * @return 0 if equal, non-zero if different
 */
int sis_hash_digest_cmp(const sis_hash_digest_t *a, const sis_hash_digest_t *b);

/**
 * Convert digest to hex string for display.
 *
 * @param d       Digest
 * @param hex_out Output buffer (must be at least 2*len+1 bytes)
 */
void sis_hash_digest_to_hex(const sis_hash_digest_t *d, char *hex_out);

/* ============================================================================
 * L7: Collision Resistance and Security Analysis
 * ============================================================================
 */

/**
 * Attempt to find a collision in the SIS hash function.
 *
 * For demonstration/testing with small parameters: uses birthday
 * method to find x ≠ x' such that H(x) = H(x').
 *
 * Complexity: O(2^(n·log₂(q)/2)) birthday bound.
 *
 * @param ctx     Hash context (small parameters for demo)
 * @param x1      Output: first preimage
 * @param x2      Output: second preimage (collision)
 * @return true if collision found
 */
bool sis_hash_find_collision_demo(sis_hash_ctx_t *ctx,
                                   uint8_t **x1, size_t *len1,
                                   uint8_t **x2, size_t *len2);

/**
 * Verify collision resistance property:
 * Check that H(x1) = H(x2) but x1 ≠ x2.
 *
 * @return true if valid collision
 */
bool sis_hash_verify_collision(sis_hash_ctx_t *ctx,
                                const uint8_t *x1, size_t len1,
                                const uint8_t *x2, size_t len2);

/**
 * Entropy loss analysis: how much entropy is lost by SIS compression.
 *
 * Input entropy: m bits (for {0,1}^m)
 * Output entropy: n·log₂(q) bits
 * Entropy loss:   m - n·log₂(q) bits
 *
 * This gap determines the collision resistance level.
 */
double sis_hash_entropy_loss(size_t m, size_t n, int64_t q);

/* ============================================================================
 * L8: SWIFFT — FFT-based SIS Hashing
 * ============================================================================
 *
 * SWIFFT (Sliding Window FFT Hashing) improves SIS-based hashing using
 * the NTT (Number Theoretic Transform) over polynomial rings.
 *
 * The ring structure R = ℤ_q[x]/(x^n+1) enables O(n·log n) multiplication
 * instead of O(n²) matrix-vector multiply.
 *
 * SWIFFT compression: {0,1}^(m·n) → ℤ_q^n with m parallel ring elements.
 */

/**
 * Check if SWIFFT-compatible parameters are available:
 *   - q ≡ 1 (mod 2n)  (primitive 2n-th root of unity exists)
 *   - n is a power of 2
 *
 * @return true if SWIFFT can be used
 */
bool sis_hash_swifft_available(size_t n, int64_t q);

/**
 * SWIFFT hash function (one-shot, FFT-accelerated).
 *
 * Uses NTT to compute A·x mod q in O(n·log n·m) time,
 * compared to O(n²·m) for naive matrix multiply.
 *
 * This is a proof-of-concept implementation with explicit
 * coefficient operations (NTT optimization left as exercise).
 *
 * @param n        Ring dimension (power of 2)
 * @param m        Number of ring elements
 * @param q        Modulus (prime, q ≡ 1 mod 2n)
 * @param data     Input data (binary)
 * @param data_len Input length
 * @param digest   Output digest
 * @return 0 on success
 */
int sis_hash_swifft(size_t n, size_t m, int64_t q,
                    const uint8_t *data, size_t data_len,
                    sis_hash_digest_t *digest);

#endif /* HASH_H */

/*
 * hbs_common.h — Common Definitions for Hash-Based Signatures
 *
 * Provides core types and utility functions shared across all
 * hash-based signature schemes: Lamport, WOTS+, MSS, XMSS, SPHINCS+.
 *
 * L1 Definitions:
 *   - Byte array (fixed-size buffer for hash outputs, keys, signatures)
 *   - Hash function abstraction (256-bit and 512-bit output)
 *   - Seed for pseudorandom key generation
 *   - Address structure for hypertree addressing (XMSS/SPHINCS+)
 *
 * L2 Core Concepts:
 *   - Preimage resistance: Given h = H(x), infeasible to find x
 *   - Second-preimage resistance: Given x, infeasible to find x' ≠ x with H(x') = H(x)
 *   - Collision resistance: Infeasible to find any x ≠ x' with H(x) = H(x')
 *   - One-way function: Hash function as cryptographic OWF
 *
 * L3 Mathematical Structures:
 *   - Hash function H: {0,1}* → {0,1}^n (modeled as random oracle in ROM)
 *   - Iterated hash: Merkle-Damgård construction (SHA-256)
 *   - Domain separation: H_msg ≠ H_node ≠ H_leaf via prefix
 *
 * Reference:
 *   - FIPS 180-4: Secure Hash Standard (SHA-256)
 *   - RFC 8391: XMSS — eXtended Merkle Signature Scheme
 *   - NIST SP 800-208: Recommendation for Stateful HBS
 *   - Bernstein et al. (2015): SPHINCS — practical stateless HBS
 *
 * Courses: MIT 6.875 (Cryptography), Stanford CS255 (Crypto),
 *          Princeton COS 551 (Advanced Crypto), ETH 263-4660
 */

#ifndef HBS_COMMON_H
#define HBS_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ------------------------------------------------------------------
 * Constants
 * ------------------------------------------------------------------ */

/* Security parameter: n = 256 bits (SHA-256 output size) */
#define HBS_N           32    /* bytes */
#define HBS_N_BITS      256   /* bits */

/* SHA-512 output size for SPHINCS+ robustness (optional) */
#define HBS_N512        64    /* bytes */

/* Generic sizes */
#define HBS_SEED_LEN    32    /* seed for PRF */
#define HBS_MAX_MSG     8192  /* max message length */

/* Winternitz parameter w (power of 2, typically 16) */
#define WOTS_W          16
#define WOTS_LOG_W      4     /* log2(16) = 4 */
#define WOTS_LEN1       64    /* ceil(8n / log2(w)) = ceil(256/4) = 64 */
#define WOTS_LEN2       3     /* floor(log2(L1*(w-1)) / log2(w)) + 1 = 3 */
#define WOTS_LEN        67    /* L1 + L2 = 67 WOTS+ chain elements */
#define WOTS_CHAIN_MAX  15    /* w - 1 */

/* Merkle tree parameters */
#define HBS_MSS_TREE_HEIGHT 20    /* 2^20 leaves = ~1M signatures */
#define HBS_XMSS_TREE_HEIGHT 10   /* XMSS subtree height */

/* SPHINCS+ parameters (NIST Level I: 128-bit post-quantum security) */
#define SPX_N           16    /* Haraka-256 would give 256-bit, using 128-bit for demo */
#define SPX_FULL_N      32    /* Full 256-bit for real security */
#define SPX_H           60    /* Hypertree total height */
#define SPX_D           10    /* Hypertree layers */
#define SPX_H_PRIME     6     /* Height of each subtree = 60/10 */
#define SPX_A           12    /* FORS address bits = 2^12 leaves */
#define SPX_K           14    /* FORS trees (security tradeoff) */
#define SPX_T           40    /* FORS threshold = 2^12 / (2^6-1) round up approx */
#define SPX_FORS_T      20    /* FORS trees */
#define SPX_FORS_K      6     /* FORS secret key elements */

/* ----------------------------------------------------------------
 * Byte Array Type: n-byte value (used for keys, hashes, seeds)
 * ---------------------------------------------------------------- */
typedef struct {
    uint8_t data[HBS_N];
} hbs_byte32_t;

typedef struct {
    uint8_t data[HBS_N512];
} hbs_byte64_t;

typedef struct {
    uint8_t *data;
    size_t   len;
} hbs_bytes_t;

/* ----------------------------------------------------------------
 * Hash Function Context
 *
 * SHA-256 internal state (32-bit words × 8 working variables)
 * ---------------------------------------------------------------- */
typedef struct {
    uint32_t state[8];       /* H0..H7 hash state */
    uint64_t bitlen;          /* total bits processed */
    uint8_t  block[64];       /* current 512-bit block */
    uint8_t  block_idx;       /* bytes in current block */
} hbs_sha256_ctx_t;

/* ----------------------------------------------------------------
 * PRF Key: Used for pseudorandom key generation (XMSS, SPHINCS+)
 * ---------------------------------------------------------------- */
typedef struct {
    uint8_t seed[HBS_SEED_LEN];
} hbs_seed_t;

/* ----------------------------------------------------------------
 * Address: Hypertree address for XMSS/SPHINCS+ (RFC 8391 §4.1.6)
 *
 * Layer: hyper-tree layer (0..d-1)
 * Tree:  tree index within layer
 * Type:  0=WOTS+hash, 1=WOTS+pkCompress, 2=tree node, 3=FORS
 * ---------------------------------------------------------------- */
typedef struct {
    uint32_t layer;
    uint64_t tree;
    uint32_t type;
    uint32_t key_and_mask;   /* WOTS+ key index or L-tree index */
    uint32_t chain_addr;      /* chain index in WOTS+ */
    uint32_t hash_addr;       /* hash iteration in chain */
    uint32_t tree_height;     /* height within tree */
    uint32_t tree_index;      /* node index within tree level */
} hbs_address_t;

/* ----------------------------------------------------------------
 * Hash Function API
 * ---------------------------------------------------------------- */

/**
 * SHA-256 (FIPS 180-4)
 *
 * H: {0,1}* → {0,1}^256
 * Merkle-Damgård construction with Davies-Meyer compression.
 *
 * @param out    32-byte output buffer (256-bit hash)
 * @param data   input bytes
 * @param len    input length in bytes
 */
void hbs_sha256(uint8_t out[HBS_N], const uint8_t *data, size_t len);

/**
 * SHA-256 with domain separation prefix.
 * Hash = SHA-256(prefix || data)
 */
void hbs_sha256_prefixed(uint8_t out[HBS_N], uint8_t prefix,
                         const uint8_t *data, size_t len);

/**
 * SHA-256 of concatenation: SHA-256(a || b)
 */
void hbs_sha256_cat(uint8_t out[HBS_N],
                    const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len);

/**
 * SHA-256 of three-way concatenation: SHA-256(a || b || c)
 */
void hbs_sha256_cat3(uint8_t out[HBS_N],
                     const uint8_t *a, size_t a_len,
                     const uint8_t *b, size_t b_len,
                     const uint8_t *c, size_t c_len);

/**
 * Pseudorandom function (based on SHA-256).
 * PRF(seed, address) → n-byte output.
 * Used for generating WOTS+/FORS secret keys deterministically.
 */
void hbs_prf(uint8_t out[HBS_N], const hbs_seed_t *seed,
             const hbs_address_t *addr);

/**
 * Hash-based message authentication: H(key || message).
 * Used for randomized hashing in WOTS+.
 */
void hbs_hmac_sha256(uint8_t out[HBS_N],
                     const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len);

/* ----------------------------------------------------------------
 * Utility Functions
 * ---------------------------------------------------------------- */

/**
 * Constant-time byte comparison (resists timing side-channels).
 * Returns 0 if equal, nonzero if different.
 *
 * @param a, b  byte arrays
 * @param len   length in bytes
 * @return 0 iff a == b (constant-time)
 */
int hbs_ct_compare(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * XOR two byte arrays of equal length: out[i] = a[i] ^ b[i]
 */
void hbs_xor_bytes(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len);

/**
 * Zero a buffer (secure memory clearing, not optimized away).
 */
void hbs_secure_zero(void *ptr, size_t len);

/**
 * Convert address to a 32-byte representation for hashing.
 * Encodes all address fields in big-endian format.
 */
void hbs_address_to_bytes(uint8_t out[32], const hbs_address_t *addr);

/**
 * Convert 4-byte unsigned to big-endian bytes.
 */
void hbs_uint32_to_bytes(uint8_t out[4], uint32_t val);

/**
 * Base-w representation: convert n-byte value to base-w digits.
 * Used for Winternitz chain lengths.
 *
 * @param out        output array of base-w digits (allocated by caller, length >= out_len)
 * @param out_len    length of output array
 * @param in         input n-byte value
 * @param in_len     length of input
 * @param w          Winternitz parameter (power of 2)
 */
void hbs_base_w(uint8_t *out, size_t out_len,
                const uint8_t *in, size_t in_len, int w);

/**
 * Checksum computation for WOTS+:
 * C = Σ (w-1 - M_i), represented in base w.
 *
 * @param base_w_msg   message in base-w digits (L1 digits)
 * @param w            Winternitz parameter
 * @param checksum_out output checksum in base-w (L2 digits)
 */
void hbs_wots_checksum(const uint8_t *base_w_msg, int w,
                       uint8_t *checksum_out, size_t checksum_len);

#endif /* HBS_COMMON_H */

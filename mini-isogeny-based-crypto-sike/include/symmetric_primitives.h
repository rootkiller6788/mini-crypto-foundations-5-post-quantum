/**
 * @file symmetric_primitives.h
 * @brief Symmetric cryptographic primitives for SIKE
 *
 * SIKE uses SHAKE-128, SHAKE-256, and cSHAKE (customizable SHAKE)
 * for Fujisaki-Okamoto transform, key derivation, and hashing.
 *
 * The SHAKE family (Securing Hash Algorithm with Keccak) is an
 * extendable-output function (XOF) based on the Keccak sponge construction.
 *
 * - SHAKE-128: 128-bit security level, rate = 168 bytes
 * - SHAKE-256: 256-bit security level, rate = 136 bytes
 * - cSHAKE: customizable SHAKE with domain separation (NIST SP 800-185)
 *
 * L1 Definitions: XOF, sponge construction, Keccak permutation, SHAKE
 * L2 Core Concepts: cryptographic hash, domain separation, IND-CCA transform
 * L3 Math Structures: sponge (absorb/squeeze), Keccak-f[1600] permutation
 * L5 Algorithms: SHAKE-128, SHAKE-256, cSHAKE128, cSHAKE256
 * L7 Applications: post-quantum KEM hashing, Fujisaki-Okamoto transform
 *
 * Course References:
 * - Stanford CS355: Hash functions and KEM constructions
 * - MIT 6.875: Cryptographic primitives for post-quantum protocols
 * - CMU 15-855: Keccak sponge and SHA-3 family
 *
 * @see NIST FIPS 202: SHA-3 Standard
 * @see NIST SP 800-185: SHA-3 Derived Functions (cSHAKE)
 * @see Bertoni, Daemen, Peeters, Van Assche (2011) "The Keccak reference"
 */

#ifndef SYMMETRIC_PRIMITIVES_H
#define SYMMETRIC_PRIMITIVES_H

#include <stdint.h>
#include <stddef.h>

/* ===== L1: Keccak-p permutation parameters ===== */

/** Keccak-p state width in bits (always 1600 for SHA-3/SHAKE) */
#define KECCAK_STATE_WORDS  25
#define KECCAK_STATE_BYTES  200
#define KECCAK_LANE_BITS    64

/** Keccak-p rounds for full security */
#define KECCAK_ROUNDS       24

/** Sponge rate and capacity for SHAKE-128 */
#define SHAKE128_RATE_BYTES 168
#define SHAKE128_RATE_BITS  1344

/** Sponge rate and capacity for SHAKE-256 */
#define SHAKE256_RATE_BYTES 136
#define SHAKE256_RATE_BITS  1088

/* ===== L1: Keccak state type ===== */

/**
 * Keccak-p[1600, 24] permutation state.
 *
 * The state is organized as a 5×5 array of 64-bit lanes,
 * indexed by (x, y) with x, y ∈ [0, 4]:
 *   state[x + 5*y] = lane (x, y)
 *
 * The permutation consists of 5 steps repeated over 24 rounds:
 *   θ (theta):  parity computation and diffusion
 *   ρ (rho):    bitwise rotation of each lane
 *   π (pi):     permutation of lane positions
 *   χ (chi):    5-bit S-box applied to each row
 *   ι (iota):   round constant injection
 */
typedef struct {
    uint64_t lanes[KECCAK_STATE_WORDS];  /**< 25 × 64-bit lanes */
} keccak_state_t;

/* ===== L5: Keccak-f permutation ===== */

/**
 * Keccak-f[1600] permutation (single round).
 *
 * Applies one round of the Keccak permutation: θ ∘ ρ ∘ π ∘ χ ∘ ι.
 * The round constant RC[ir] is used for the ι step.
 *
 * @param state  Keccak state (modified in place)
 * @param ir     Round index (0..23)
 */
void keccak_f_round(keccak_state_t *state, int ir);

/**
 * Keccak-f[1600] permutation (full 24 rounds).
 *
 * This is the core permutation used throughout the SHA-3 family.
 *
 * @param state  Keccak state (modified in place)
 */
void keccak_f_permute(keccak_state_t *state);

/* ===== L5: SHAKE XOF (Extendable-Output Function) ===== */

/**
 * SHAKE-128 XOF.
 *
 * Absorbs input data into the sponge and squeezes output bytes.
 *
 * Algorithm:
 *   1. Initialize state to zero
 *   2. Absorb: XOR input blocks into state, apply Keccak-f
 *   3. Squeeze: read from state, apply Keccak-f between blocks
 *
 * @param output    Output byte buffer
 * @param out_len   Number of output bytes to produce
 * @param input     Input byte buffer
 * @param in_len    Number of input bytes
 */
void shake128(uint8_t *output, size_t out_len,
              const uint8_t *input, size_t in_len);

/**
 * SHAKE-256 XOF.
 *
 * Same construction as SHAKE-128 but with rate=136 bytes (higher capacity,
 * thus higher security level).
 *
 * @param output    Output byte buffer
 * @param out_len   Number of output bytes to produce
 * @param input     Input byte buffer
 * @param in_len    Number of input bytes
 */
void shake256(uint8_t *output, size_t out_len,
              const uint8_t *input, size_t in_len);

/**
 * cSHAKE128: customizable SHAKE-128 with domain separation.
 *
 * cSHAKE128(X, L, N, S) = SHAKE-128(encode(bytepad(N||S, 168)) || X)
 * where N is the function name and S is the customization string.
 *
 * This provides domain separation: different uses of SHAKE-128
 * produce independent outputs even with the same input data.
 *
 * @param output     Output byte buffer
 * @param out_len    Number of output bytes
 * @param input      Main input data X
 * @param in_len     Length of X
 * @param name       Function name N (domain separator)
 * @param name_len   Length of N
 * @param custom     Customization string S
 * @param custom_len Length of S
 */
void cshake128(uint8_t *output, size_t out_len,
               const uint8_t *input, size_t in_len,
               const uint8_t *name, size_t name_len,
               const uint8_t *custom, size_t custom_len);

/**
 * cSHAKE256: customizable SHAKE-256 with domain separation.
 *
 * Same as cSHAKE128 but with SHAKE-256 rate (136 bytes).
 */
void cshake256(uint8_t *output, size_t out_len,
               const uint8_t *input, size_t in_len,
               const uint8_t *name, size_t name_len,
               const uint8_t *custom, size_t custom_len);

/* ===== L4: Sponge construction abstraction ===== */

/**
 * Absorb phase: feed input into the sponge state.
 *
 * Each input block is XORed into the first rate_bytes of the state,
 * then Keccak-f is applied.
 *
 * @param state       Sponge state
 * @param rate_bytes  Rate in bytes (168 for SHAKE-128, 136 for SHAKE-256)
 * @param input       Input data
 * @param len         Input length
 */
void sponge_absorb(keccak_state_t *state, int rate_bytes,
                   const uint8_t *input, size_t len);

/**
 * Squeeze phase: extract output from the sponge state.
 *
 * Output bytes are read from the first rate_bytes of the state.
 * After rate_bytes bytes, Keccak-f is re-applied.
 *
 * @param state       Sponge state
 * @param rate_bytes  Rate in bytes
 * @param output      Output buffer
 * @param len         Number of bytes to squeeze
 */
void sponge_squeeze(keccak_state_t *state, int rate_bytes,
                    uint8_t *output, size_t len);

/**
 * bytepad function for cSHAKE (NIST SP 800-185).
 *
 * bytepad(X, w):
 *   1. z = left_encode(w)
 *   2. Pad X with zeros to a multiple of w bytes
 *   3. Return z || padded_X
 *
 * This ensures the input to cSHAKE is properly aligned to the rate.
 *
 * @param output    Output buffer for bytepad result
 * @param out_len   Output length
 * @param input     Input data
 * @param in_len    Input length
 * @param w         Block width (rate in bytes)
 */
void bytepad(uint8_t *output, size_t *out_len,
             const uint8_t *input, size_t in_len, int w);

/**
 * left_encode function (NIST SP 800-185).
 *
 * Encodes a non-negative integer as a byte string:
 *   left_encode(x) = len(n) || n
 * where n is the big-endian encoding of x, and len(n) is the
 * byte length of n (1 byte).
 *
 * @param buf  Output buffer (at least 9 bytes)
 * @param x    Integer to encode
 * @return Number of bytes written
 */
size_t left_encode(uint8_t *buf, uint64_t x);

/**
 * right_encode function (NIST SP 800-185).
 *
 * Encodes a non-negative integer as a byte string in reverse:
 *   right_encode(x) = n || len(n)
 *
 * @param buf  Output buffer (at least 9 bytes)
 * @param x    Integer to encode
 * @return Number of bytes written
 */
size_t right_encode(uint8_t *buf, uint64_t x);

/* ===== L5: SIKE-specific hash constructions ===== */

/**
 * Hash function F for SIKE (SHAKE-256 with prefix).
 *
 * F(j) = SHAKE-256("SIKEp434" || encode(j), 32)
 * Used to derive the shared secret from the j-invariant.
 *
 * @param ss     Output shared secret (SIKE_SHARED_SECRET_BYTES bytes)
 * @param j_re   j-invariant real part
 * @param j_im   j-invariant imaginary part
 * @param prime  SIKE prime value (for domain separation)
 */
void sike_hash_function_f(uint8_t *ss, uint64_t j_re, uint64_t j_im,
                          uint64_t prime);

/**
 * Hash function G for SIKE (cSHAKE-128).
 *
 * Used in the Fujisaki-Okamoto transform to derive the
 * ephemeral secret from the message.
 *
 * G(m || pk) = cSHAKE128("SIKEp434_CCA", m || pk, eA)
 * (output length = eA bits)
 *
 * @param output     Output ephemeral secret bits
 * @param msg        Message (random bytes)
 * @param msg_len    Message length
 * @param pk         Public key bytes
 * @param pk_len     Public key length
 * @param prime      SIKE prime value (for domain separation)
 * @return 1 on success
 */
int sike_hash_function_g(uint8_t *output,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *pk, size_t pk_len,
                          uint64_t prime);

/**
 * Hash function H for SIKE (cSHAKE-256).
 *
 * Used in the Fujisaki-Okamoto transform to derive the
 * session key confirmation.
 *
 * @param output     Output hash
 * @param input      Input data
 * @param in_len     Input length
 * @param prime      SIKE prime value (for domain separation)
 */
void sike_hash_function_h(uint8_t *output, size_t out_len,
                           const uint8_t *input, size_t in_len,
                           uint64_t prime);

/**
 * Generate cryptographically secure random bytes.
 *
 * Uses OS-provided randomness (/dev/urandom, getrandom(), or BCryptGenRandom).
 * This is crucial for security: predictable randomness breaks IND-CCA.
 *
 * @param buf   Output buffer
 * @param len   Number of random bytes to generate
 * @return 1 on success, 0 on failure
 */
int sike_random_bytes(uint8_t *buf, size_t len);

#endif /* SYMMETRIC_PRIMITIVES_H */

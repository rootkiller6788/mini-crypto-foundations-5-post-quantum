/**
 * kem_interface.h — Key Encapsulation Mechanism (KEM) Interface
 *
 * Defines the abstract KEM API as specified by NIST PQC Round 3.
 * A KEM provides IND-CCA2 secure key establishment:
 *
 *   (pk, sk) ← KeyGen()
 *   (ct, ss) ← Encaps(pk)
 *   ss       ← Decaps(sk, ct)
 *
 * This interface models the FIPS 203 ML-KEM (CRYSTALS-Kyber) structure.
 * The API follows the NIST PQC API specification with three core functions
 * plus auxiliary operations for key management and serialization.
 *
 * Cryptographic Properties:
 *   - IND-CCA2: Ciphertext indistinguishability under adaptive chosen-ciphertext
 *   - Correctness: Pr[Decaps(sk, Encaps(pk)) = ss] ≥ 1 - 2^{-128}
 *   - FO Transform: Fujisaki-Okamoto transform provides CCA from CPA
 *
 * FIPS 203 ML-KEM Parameter Sets:
 *   ML-KEM-512:  NIST Cat 1, |pk|=800, |sk|=1632, |ct|=768, |ss|=32
 *   ML-KEM-768:  NIST Cat 3, |pk|=1184, |sk|=2400, |ct|=1088, |ss|=32
 *   ML-KEM-1024: NIST Cat 5, |pk|=1568, |sk|=3168, |ct|=1568, |ss|=32
 *
 * References:
 *   - FIPS 203 (2024): Module-Lattice-Based KEM Standard
 *   - Bos et al. (2018): CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM
 *   - Dent (2003): FO transform and IND-CCA2 security
 *   - NIST PQC API Specification (2019)
 *
 * Course Mapping:
 *   - Princeton COS 522 (applied cryptography)
 *   - MIT 6.845 (quantum-resistant key exchange)
 *   - ETH 263-4650 (lattice-based constructions)
 */

#ifndef KEM_INTERFACE_H
#define KEM_INTERFACE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "nist_pqc.h"

/* ──────────────────────────────────────────────
 * KEM Key Sizes (ML-KEM / Kyber)
 * ────────────────────────────────────────────── */

#define KEM512_PUBLIC_KEY_BYTES     800
#define KEM512_SECRET_KEY_BYTES    1632
#define KEM512_CIPHERTEXT_BYTES     768
#define KEM512_SHARED_SECRET_BYTES   32

#define KEM768_PUBLIC_KEY_BYTES    1184
#define KEM768_SECRET_KEY_BYTES    2400
#define KEM768_CIPHERTEXT_BYTES    1088
#define KEM768_SHARED_SECRET_BYTES   32

#define KEM1024_PUBLIC_KEY_BYTES   1568
#define KEM1024_SECRET_KEY_BYTES   3168
#define KEM1024_CIPHERTEXT_BYTES   1568
#define KEM1024_SHARED_SECRET_BYTES  32

/* Maximum sizes across all KEMs */
#define KEM_MAX_PUBLIC_KEY_BYTES    1568
#define KEM_MAX_SECRET_KEY_BYTES    3168
#define KEM_MAX_CIPHERTEXT_BYTES    1568
#define KEM_MAX_SHARED_SECRET_BYTES   64

/* ──────────────────────────────────────────────
 * KEM Key Pair
 * ────────────────────────────────────────────── */

typedef struct {
    uint8_t public_key[KEM_MAX_PUBLIC_KEY_BYTES];
    uint8_t secret_key[KEM_MAX_SECRET_KEY_BYTES];
    size_t public_key_len;
    size_t secret_key_len;
    NistAlgorithmId algorithm;
    NistSecurityCategory security_category;
} KemKeyPair;

/* ──────────────────────────────────────────────
 * KEM Ciphertext + Shared Secret
 * ────────────────────────────────────────────── */

typedef struct {
    uint8_t ciphertext[KEM_MAX_CIPHERTEXT_BYTES];
    uint8_t shared_secret[KEM_MAX_SHARED_SECRET_BYTES];
    size_t ciphertext_len;
    size_t shared_secret_len;
    NistAlgorithmId algorithm;
} KemEncapsulation;

/* ──────────────────────────────────────────────
 * KEM Operation Result
 * ────────────────────────────────────────────── */

typedef enum {
    KEM_SUCCESS = 0,
    KEM_ERROR_INVALID_PARAMETER = -1,
    KEM_ERROR_KEY_GEN_FAILED = -2,
    KEM_ERROR_ENCAPS_FAILED = -3,
    KEM_ERROR_DECAPS_FAILED = -4,
    KEM_ERROR_DECRYPTION_MISMATCH = -5,
    KEM_ERROR_INSUFFICIENT_BUFFER = -6
} KemResult;

/* ──────────────────────────────────────────────
 * NIST KEM API
 *
 * Following the NIST PQC API specification:
 *   crypto_kem_keypair(pk, sk)
 *   crypto_kem_enc(ct, ss, pk)
 *   crypto_kem_dec(ss, ct, sk)
 * ────────────────────────────────────────────── */

/**
 * Generate a KEM key pair for the specified algorithm.
 * The pk and sk buffers must be sized according to the algorithm's parameters.
 *
 * This is a reference implementation that demonstrates the API structure.
 * For production use, use the official NIST-verified implementations.
 *
 * Complexity: Variable per algorithm; Kyber O(n log n) for NTT
 * Returns: KEM_SUCCESS or error code
 */
KemResult kem_keygen(NistAlgorithmId algorithm,
                      uint8_t *public_key, size_t *pk_len,
                      uint8_t *secret_key, size_t *sk_len);

/**
 * Encapsulate a shared secret under the given public key.
 * Produces a ciphertext and a shared secret.
 *
 * Complexity: O(n log n) for Kyber encapsulation
 * Returns: KEM_SUCCESS or error code
 */
KemResult kem_encaps(NistAlgorithmId algorithm,
                      const uint8_t *public_key, size_t pk_len,
                      uint8_t *ciphertext, size_t *ct_len,
                      uint8_t *shared_secret, size_t *ss_len);

/**
 * Decapsulate a shared secret from a ciphertext using the secret key.
 *
 * Complexity: O(n log n) for Kyber decapsulation
 * Returns: KEM_SUCCESS or error code
 */
KemResult kem_decaps(NistAlgorithmId algorithm,
                      const uint8_t *secret_key, size_t sk_len,
                      const uint8_t *ciphertext, size_t ct_len,
                      uint8_t *shared_secret, size_t *ss_len);

/**
 * Get the expected public key size for an algorithm.
 * Returns 0 if algorithm is not a KEM.
 * Complexity: O(1)
 */
size_t kem_public_key_size(NistAlgorithmId algorithm);

/**
 * Get the expected secret key size for an algorithm.
 * Returns 0 if algorithm is not a KEM.
 * Complexity: O(1)
 */
size_t kem_secret_key_size(NistAlgorithmId algorithm);

/**
 * Get the expected ciphertext size for an algorithm.
 * Returns 0 if algorithm is not a KEM.
 * Complexity: O(1)
 */
size_t kem_ciphertext_size(NistAlgorithmId algorithm);

/**
 * Get the expected shared secret size for an algorithm.
 * Returns 0 if algorithm is not a KEM.
 * Complexity: O(1)
 */
size_t kem_shared_secret_size(NistAlgorithmId algorithm);

/**
 * Check if an algorithm is a KEM (as opposed to a signature scheme).
 * Complexity: O(1)
 */
bool kem_is_kem_algorithm(NistAlgorithmId algorithm);

/**
 * Compute the communication overhead of a KEM.
 * Returns total bytes transmitted (pk + ct) for a full key exchange.
 * Complexity: O(1)
 */
size_t kem_communication_overhead(NistAlgorithmId algorithm);

/**
 * Compute the storage overhead of a KEM.
 * Returns total bytes stored (sk only, since pk is public).
 * Complexity: O(1)
 */
size_t kem_storage_overhead(NistAlgorithmId algorithm);

/**
 * KEM algorithm comparison summary.
 * Prints a formatted table of all KEM algorithms and their parameters.
 * Complexity: O(k) where k = number of KEMs
 */
void kem_print_comparison_table(void);

/**
 * Convert KemResult to human-readable string.
 * Complexity: O(1)
 */
const char *kem_result_string(KemResult result);

#endif /* KEM_INTERFACE_H */

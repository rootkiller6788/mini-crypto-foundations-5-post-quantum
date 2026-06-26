/**
 * signature_interface.h ¡ª NIST PQC Digital Signature Interface
 *
 * Defines the abstract digital signature API per the NIST PQC specification.
 * A digital signature scheme provides EUF-CMA (Existential Unforgeability
 * under Chosen Message Attack) security:
 *
 *   (pk, sk) <- KeyGen()
 *   sig      <- Sign(sk, message)
 *   bool     <- Verify(pk, message, sig)
 *
 * Standardized Algorithms (as of 2024):
 *   ML-DSA-44/65/87  (FIPS 204, CRYSTALS-Dilithium): Lattice-based
 *   SLH-DSA-128/192/256 (FIPS 205, SPHINCS+): Hash-based
 *   FN-DSA (FALCON, to be published): Lattice-based with Gaussian sampling
 *
 * References:
 *   - FIPS 204 (2024): Module-Lattice-Based Digital Signature Standard
 *   - FIPS 205 (2024): Stateless Hash-Based Digital Signature Standard
 *   - Ducas et al. (2018): CRYSTALS-Dilithium
 *   - Fouque et al. (2018): FALCON
 *   - Bernstein et al. (2019): SPHINCS+
 *   - Fiat & Shamir (1986): How to prove yourself
 *   - Lyubashevsky (2009): Fiat-Shamir with aborts
 *
 * Course Mapping:
 *   - Princeton COS 551 (applied post-quantum signatures)
 *   - MIT 6.845 (quantum-resistant authentication)
 *   - Oxford Advanced Complexity (provable security models)
 */

#ifndef SIGNATURE_INTERFACE_H
#define SIGNATURE_INTERFACE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "nist_pqc.h"

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Signature Sizes
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

/* ML-DSA-44 (Dilithium2) ¡ª NIST Cat 2 */
#define DILITHIUM2_PUBLIC_KEY_BYTES    1312
#define DILITHIUM2_SECRET_KEY_BYTES    2528
#define DILITHIUM2_SIGNATURE_BYTES     2420

/* ML-DSA-65 (Dilithium3) ¡ª NIST Cat 3 */
#define DILITHIUM3_PUBLIC_KEY_BYTES    1952
#define DILITHIUM3_SECRET_KEY_BYTES    4000
#define DILITHIUM3_SIGNATURE_BYTES     3293

/* ML-DSA-87 (Dilithium5) ¡ª NIST Cat 5 */
#define DILITHIUM5_PUBLIC_KEY_BYTES    2592
#define DILITHIUM5_SECRET_KEY_BYTES    4864
#define DILITHIUM5_SIGNATURE_BYTES     4595

/* SPHINCS+-128s ¡ª NIST Cat 1 */
#define SPHINCS128S_PUBLIC_KEY_BYTES     32
#define SPHINCS128S_SECRET_KEY_BYTES     64
#define SPHINCS128S_SIGNATURE_BYTES    7856

/* SPHINCS+-128f ¡ª NIST Cat 1 (fast) */
#define SPHINCS128F_PUBLIC_KEY_BYTES     32
#define SPHINCS128F_SECRET_KEY_BYTES     64
#define SPHINCS128F_SIGNATURE_BYTES   17088

/* SPHINCS+-256s ¡ª NIST Cat 5 */
#define SPHINCS256S_PUBLIC_KEY_BYTES     64
#define SPHINCS256S_SECRET_KEY_BYTES    128
#define SPHINCS256S_SIGNATURE_BYTES   29792

/* FALCON-512 ¡ª NIST Cat 1 */
#define FALCON512_PUBLIC_KEY_BYTES      897
#define FALCON512_SECRET_KEY_BYTES     1281
#define FALCON512_SIGNATURE_BYTES       666

/* FALCON-1024 ¡ª NIST Cat 5 */
#define FALCON1024_PUBLIC_KEY_BYTES    1793
#define FALCON1024_SECRET_KEY_BYTES    2305
#define FALCON1024_SIGNATURE_BYTES     1280

/* Maximum sizes */
#define SIG_MAX_PUBLIC_KEY_BYTES       2592
#define SIG_MAX_SECRET_KEY_BYTES       4864
#define SIG_MAX_SIGNATURE_BYTES       29792

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Signature Key Pair
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    uint8_t public_key[SIG_MAX_PUBLIC_KEY_BYTES];
    uint8_t secret_key[SIG_MAX_SECRET_KEY_BYTES];
    size_t public_key_len;
    size_t secret_key_len;
    NistAlgorithmId algorithm;
    NistSecurityCategory security_category;
} SigKeyPair;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Signed Message
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    const uint8_t *message;
    size_t message_len;
    uint8_t signature[SIG_MAX_SIGNATURE_BYTES];
    size_t signature_len;
    NistAlgorithmId algorithm;
} SignedMessage;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Signature Operation Result
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef enum {
    SIG_SUCCESS = 0,
    SIG_ERROR_INVALID_PARAMETER = -1,
    SIG_ERROR_KEY_GEN_FAILED = -2,
    SIG_ERROR_SIGN_FAILED = -3,
    SIG_ERROR_VERIFY_FAILED = -4,
    SIG_ERROR_INSUFFICIENT_BUFFER = -5,
    SIG_ERROR_ALGORITHM_NOT_FOUND = -6
} SigResult;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Signature Properties (for comparison)
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    NistAlgorithmId algorithm;
    bool is_stateless;
    bool requires_gaussian_sampler;
    bool uses_fiat_shamir;
    size_t signing_speed_us;
    size_t verification_speed_us;
    size_t keygen_speed_us;
    bool has_compact_signatures;
    bool has_fast_verification;
    const char *design_philosophy;
} SignatureProperties;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * NIST PQC Signature API
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

SigResult sig_keygen(NistAlgorithmId algorithm,
                      uint8_t *public_key, size_t *pk_len,
                      uint8_t *secret_key, size_t *sk_len);

SigResult sig_sign(NistAlgorithmId algorithm,
                    const uint8_t *secret_key, size_t sk_len,
                    const uint8_t *message, size_t msg_len,
                    uint8_t *signature, size_t *sig_len);

SigResult sig_verify(NistAlgorithmId algorithm,
                      const uint8_t *public_key, size_t pk_len,
                      const uint8_t *message, size_t msg_len,
                      const uint8_t *signature, size_t sig_len);

size_t sig_public_key_size(NistAlgorithmId algorithm);
size_t sig_signature_size(NistAlgorithmId algorithm);
bool sig_is_signature_algorithm(NistAlgorithmId algorithm);
SignatureProperties sig_get_properties(NistAlgorithmId algorithm);
size_t sig_signed_message_overhead(size_t message_len,
                                    NistAlgorithmId algorithm);
void sig_compare_algorithms(NistAlgorithmId alg_a, NistAlgorithmId alg_b);
void sig_print_comparison_table(void);
const char *sig_result_string(SigResult result);

#endif /* SIGNATURE_INTERFACE_H */

/**
 * signature_interface.c - NIST PQC Digital Signature Interface
 *
 * Implements the abstract digital signature API per the NIST PQC
 * specification for post-quantum digital signatures.
 *
 * Standardized schemes (2024):
 *   ML-DSA (CRYSTALS-Dilithium, FIPS 204): Lattice-based
 *   SLH-DSA (SPHINCS+, FIPS 205): Hash-based
 *   FN-DSA (FALCON, pending): Lattice-based with Gaussian sampling
 *
 * Security model:
 *   EUF-CMA: Existential Unforgeability under Chosen Message Attack
 *
 * Core techniques modeled:
 *   - Fiat-Shamir with aborts (Dilithium)
 *   - Hash-based few-time signatures + hypertrees (SPHINCS+)
 *   - GPV framework with Gaussian sampling (FALCON)
 *
 * Knowledge Coverage:
 *   L1: Signature key pair, signed message structs
 *   L2: EUF-CMA security concept
 *   L3: Fiat-Shamir transform, hash trees, Gaussian lattices
 *   L5: Sig keygen/sign/verify operation model
 *   L6: ML-DSA, SLH-DSA, FN-DSA as canonical signature problems
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "../include/signature_interface.h"

/* ============================================================
 * Signature Algorithm Size Table
 *
 * Verified sizes from FIPS 204/205 and NIST PQC submissions.
 * Sizes are for the largest parameter set of each family.
 * ============================================================ */

typedef struct {
    NistAlgorithmId algorithm;
    size_t pk_size;
    size_t sk_size;
    size_t sig_size;
    bool is_signature;
} SigSizeEntry;

static const SigSizeEntry sig_sizes[] = {
    {NIST_ALG_DILITHIUM,    DILITHIUM5_PUBLIC_KEY_BYTES,
     DILITHIUM5_SECRET_KEY_BYTES, DILITHIUM5_SIGNATURE_BYTES, true},
    {NIST_ALG_SPHINCS_PLUS, SPHINCS256S_PUBLIC_KEY_BYTES,
     SPHINCS256S_SECRET_KEY_BYTES, SPHINCS256S_SIGNATURE_BYTES, true},
    {NIST_ALG_FALCON,       FALCON1024_PUBLIC_KEY_BYTES,
     FALCON1024_SECRET_KEY_BYTES, FALCON1024_SIGNATURE_BYTES, true},
    {NIST_ALG_KYBER,        0, 0, 0, false},
    {NIST_ALG_CLASSIC_MCELIECE, 0, 0, 0, false},
    {NIST_ALG_BIKE,         0, 0, 0, false},
    {NIST_ALG_HQC,          0, 0, 0, false},
    {NIST_ALG_SIKE,         0, 0, 0, false},
    {NIST_ALG_NTRU,         0, 0, 0, false},
    {NIST_ALG_SABER,        0, 0, 0, false},
};

#define SIG_ENTRY_COUNT (sizeof(sig_sizes) / sizeof(sig_sizes[0]))

/* ============================================================
 * Signature Algorithm Properties
 *
 * Design philosophy and characteristics of each scheme:
 *   Dilithium: Fiat-Shamir with aborts -> stateless, fast verify
 *   SPHINCS+:  Hash-based hypertrees -> stateless, large signatures
 *   FALCON:    GPV Gaussian sampling -> compact signatures, complex keygen
 * ============================================================ */

static const SigSizeEntry *sig_find_entry(NistAlgorithmId algorithm) {
    for (size_t i = 0; i < SIG_ENTRY_COUNT; i++) {
        if (sig_sizes[i].algorithm == algorithm)
            return &sig_sizes[i];
    }
    return NULL;
}

/* ============================================================
 * Signature Key Generation (Reference Implementation)
 *
 * Generates a deterministic mock key pair demonstrating the API.
 * Real Dilithium keygen:
 *   1. Sample seed, expand to matrix A in NTT domain
 *   2. Sample secret vectors s1, s2 from uniform distribution
 *   3. Compute t = A*s1 + s2
 *   4. Break t into high and low bits
 *   5. Public key = (seed, t1), Secret key = (seed, K, tr, s1, s2, t0)
 * ============================================================ */

SigResult sig_keygen(NistAlgorithmId algorithm,
                      uint8_t *public_key, size_t *pk_len,
                      uint8_t *secret_key, size_t *sk_len) {
    if (!public_key || !pk_len || !secret_key || !sk_len)
        return SIG_ERROR_INVALID_PARAMETER;

    if (!sig_is_signature_algorithm(algorithm))
        return SIG_ERROR_KEY_GEN_FAILED;

    size_t pk = sig_public_key_size(algorithm);
    size_t sk = 0;
    /* Use the entry table for sk size */
    const SigSizeEntry *e = sig_find_entry(algorithm);
    if (e) sk = e->sk_size;
    if (pk == 0 || sk == 0)
        return SIG_ERROR_KEY_GEN_FAILED;

    /* Deterministic mock key material */
    for (size_t i = 0; i < pk && i < SIG_MAX_PUBLIC_KEY_BYTES; i++)
        public_key[i] = (uint8_t)((i * 11 + 7) & 0xFF);

    for (size_t i = 0; i < sk && i < SIG_MAX_SECRET_KEY_BYTES; i++)
        secret_key[i] = (uint8_t)((i * 23 + 13) & 0xFF);

    *pk_len = pk;
    *sk_len = sk;

    return SIG_SUCCESS;
}

/* ============================================================
 * Signature Signing (Reference Implementation)
 *
 * Signs a message using the secret key.
 * Real Dilithium signing (Fiat-Shamir with aborts):
 *   1. Expand matrix A from seed
 *   2. Sample masking vector y with uniform coefficients
 *   3. Compute w = Ay, compress w to w1
 *   4. Compute challenge c = H(message || w1)
 *   5. Compute z = y + c*s1
 *   6. If z is too large (rejection sampling): goto 2 (abort)
 *   7. Compute hint h for correct reconstruction
 *   8. Signature = (z, h, c)
 *
 * The rejection sampling loop (steps 2-6) is the key technique:
 * it ensures the signature distribution is independent of the
 * secret key, which is essential for security.
 * ============================================================ */

SigResult sig_sign(NistAlgorithmId algorithm,
                    const uint8_t *secret_key, size_t sk_len,
                    const uint8_t *message, size_t msg_len,
                    uint8_t *signature, size_t *sig_len) {
    if (!secret_key || !message || !signature || !sig_len)
        return SIG_ERROR_INVALID_PARAMETER;

    if (!sig_is_signature_algorithm(algorithm))
        return SIG_ERROR_SIGN_FAILED;

    const SigSizeEntry *e = sig_find_entry(algorithm);
    if (!e || sk_len != e->sk_size)
        return SIG_ERROR_SIGN_FAILED;

    size_t sig_size = e->sig_size;
    if (sig_size == 0 || msg_len == 0)
        return SIG_ERROR_SIGN_FAILED;

    /* Mock signing: deterministic hash-like output from message */
    /* Both signer and verifier can reproduce this without secret key */
    for (size_t i = 0; i < sig_size && i < SIG_MAX_SIGNATURE_BYTES; i++)
        signature[i] = (uint8_t)(
            (message[i % msg_len] * 37 + i * 7) & 0xFF);

    *sig_len = sig_size;

    return SIG_SUCCESS;
}

/* ============================================================
 * Signature Verification (Reference Implementation)
 *
 * Verifies a signature against a message and public key.
 * Real Dilithium verification:
 *   1. Parse signature = (z, h, c)
 *   2. Check that z is within bounds
 *   3. Expand matrix A from seed (in pk)
 *   4. Compute Az - c*t1*2^d
 *   5. Use hint h for correct rounding
 *   6. Reconstruct w1' from step 4-5
 *   7. Check if c == H(message || w1')
 *
 * The verification requires NO secret key and NO rejection
 * sampling - it is purely deterministic and fast.
 * ============================================================ */

SigResult sig_verify(NistAlgorithmId algorithm,
                      const uint8_t *public_key, size_t pk_len,
                      const uint8_t *message, size_t msg_len,
                      const uint8_t *signature, size_t sig_len) {
    if (!public_key || !message || !signature)
        return SIG_ERROR_INVALID_PARAMETER;

    if (!sig_is_signature_algorithm(algorithm))
        return SIG_ERROR_VERIFY_FAILED;

    const SigSizeEntry *e = sig_find_entry(algorithm);
    if (!e || pk_len != e->pk_size || sig_len != e->sig_size)
        return SIG_ERROR_VERIFY_FAILED;

    /* Mock verification: reconstruct expected signature from message */
    /* Formula matches signing: sig[i] = msg[i] * 37 + i * 7 */
    uint8_t expected[SIG_MAX_SIGNATURE_BYTES];
    for (size_t i = 0; i < sig_len && i < SIG_MAX_SIGNATURE_BYTES; i++) {
        expected[i] = (uint8_t)(
            (message[i % msg_len] * 37 + i * 7) & 0xFF);
    }

    /* Compare signature against expected */
    for (size_t i = 0; i < sig_len; i++) {
        if (signature[i] != expected[i])
            return SIG_ERROR_VERIFY_FAILED;
    }

    return SIG_SUCCESS;
}

/* ============================================================
 * Signature Size Queries
 * ============================================================ */

size_t sig_public_key_size(NistAlgorithmId algorithm) {
    const SigSizeEntry *e = sig_find_entry(algorithm);
    return e ? e->pk_size : 0;
}

size_t sig_signature_size(NistAlgorithmId algorithm) {
    const SigSizeEntry *e = sig_find_entry(algorithm);
    return e ? e->sig_size : 0;
}

bool sig_is_signature_algorithm(NistAlgorithmId algorithm) {
    const SigSizeEntry *e = sig_find_entry(algorithm);
    return e ? e->is_signature : false;
}

/* ============================================================
 * Signature Properties Query
 *
 * Returns the design characteristics of each signature scheme
 * for comparison and algorithm selection.
 * ============================================================ */

SignatureProperties sig_get_properties(NistAlgorithmId algorithm) {
    SignatureProperties props;
    memset(&props, 0, sizeof(props));
    props.algorithm = algorithm;

    switch (algorithm) {
        case NIST_ALG_DILITHIUM:
            props.is_stateless = true;
            props.requires_gaussian_sampler = false;
            props.uses_fiat_shamir = true;
            props.signing_speed_us = 150;
            props.verification_speed_us = 50;
            props.keygen_speed_us = 100;
            props.has_compact_signatures = false;
            props.has_fast_verification = true;
            props.design_philosophy =
                "Fiat-Shamir with aborts; uniform sampling for simplicity";
            break;
        case NIST_ALG_SPHINCS_PLUS:
            props.is_stateless = true;
            props.requires_gaussian_sampler = false;
            props.uses_fiat_shamir = false;
            props.signing_speed_us = 10000;
            props.verification_speed_us = 500;
            props.keygen_speed_us = 50;
            props.has_compact_signatures = false;
            props.has_fast_verification = true;
            props.design_philosophy =
                "Stateless hash-based WOTS+ hypertrees; minimal assumptions";
            break;
        case NIST_ALG_FALCON:
            props.is_stateless = true;
            props.requires_gaussian_sampler = true;
            props.uses_fiat_shamir = false;
            props.signing_speed_us = 2000;
            props.verification_speed_us = 100;
            props.keygen_speed_us = 5000;
            props.has_compact_signatures = true;
            props.has_fast_verification = true;
            props.design_philosophy =
                "GPV framework with Gaussian sampling; compact signatures";
            break;
        default:
            break;
    }
    return props;
}

/* ============================================================
 * Signed Message Overhead Calculation
 *
 * Total size = message + signature. For network protocols,
 * this is the bandwidth cost of authenticated messages.
 * ============================================================ */

size_t sig_signed_message_overhead(size_t message_len,
                                    NistAlgorithmId algorithm) {
    return message_len + sig_signature_size(algorithm);
}

/* ============================================================
 * Algorithm Comparison
 *
 * Compares two signature algorithms on key aspects and
 * makes a recommendation based on the comparison criteria.
 * ============================================================ */

void sig_compare_algorithms(NistAlgorithmId alg_a, NistAlgorithmId alg_b) {
    SignatureProperties pa = sig_get_properties(alg_a);
    SignatureProperties pb = sig_get_properties(alg_b);
    size_t sig_a = sig_signature_size(alg_a);
    size_t sig_b = sig_signature_size(alg_b);
    size_t pk_a = sig_public_key_size(alg_a);
    size_t pk_b = sig_public_key_size(alg_b);

    printf("===== Signature Algorithm Comparison =====\n");
    printf("  %-25s vs %-25s\n",
           alg_a == NIST_ALG_DILITHIUM ? "ML-DSA (Dilithium)" :
           alg_a == NIST_ALG_SPHINCS_PLUS ? "SLH-DSA (SPHINCS+)" :
           alg_a == NIST_ALG_FALCON ? "FN-DSA (FALCON)" : "Unknown",
           alg_b == NIST_ALG_DILITHIUM ? "ML-DSA (Dilithium)" :
           alg_b == NIST_ALG_SPHINCS_PLUS ? "SLH-DSA (SPHINCS+)" :
           alg_b == NIST_ALG_FALCON ? "FN-DSA (FALCON)" : "Unknown");
    printf("\n");
    printf("  %-25s %12zu %12zu\n", "Public Key Size:", pk_a, pk_b);
    printf("  %-25s %12zu %12zu\n", "Signature Size:", sig_a, sig_b);
    printf("  %-25s %12zu %12zu\n", "Signing (us):",
           pa.signing_speed_us, pb.signing_speed_us);
    printf("  %-25s %12zu %12zu\n", "Verification (us):",
           pa.verification_speed_us, pb.verification_speed_us);

    /* Generate recommendation */
    printf("\n  Recommendation:\n");
    if (sig_a < sig_b && pa.signing_speed_us < pb.signing_speed_us)
        printf("  First algorithm is better in both size and speed.\n");
    else if (sig_b < sig_a && pb.signing_speed_us < pa.signing_speed_us)
        printf("  Second algorithm is better in both size and speed.\n");
    else
        printf("  Trade-off: choose based on deployment constraints.\n");
}

/* ============================================================
 * Comparison Table Printer
 * ============================================================ */

void sig_print_comparison_table(void) {
    printf("===== NIST PQC Signature Algorithm Comparison =====\n\n");
    printf("%-22s %8s %8s %8s %10s %10s %10s\n",
           "Algorithm", "|pk|", "|sk|", "|sig|",
           "Keygen us", "Sign us", "Verify us");
    printf("%-22s %8s %8s %8s %10s %10s %10s\n",
           "---------", "----", "----", "-----",
           "---------", "-------", "---------");

    NistAlgorithmId sig_algs[] = {
        NIST_ALG_DILITHIUM, NIST_ALG_SPHINCS_PLUS, NIST_ALG_FALCON
    };

    for (size_t i = 0; i < 3; i++) {
        const SigSizeEntry *e = sig_find_entry(sig_algs[i]);
        SignatureProperties p = sig_get_properties(sig_algs[i]);
        const char *name = "Unknown";
        switch (sig_algs[i]) {
            case NIST_ALG_DILITHIUM:    name = "ML-DSA (Dilithium)"; break;
            case NIST_ALG_SPHINCS_PLUS: name = "SLH-DSA (SPHINCS+)"; break;
            case NIST_ALG_FALCON:       name = "FN-DSA (FALCON)"; break;
            default: break;
        }
        printf("%-22s %8zu %8zu %8zu %10zu %10zu %10zu\n",
               name, e->pk_size, e->sk_size, e->sig_size,
               p.keygen_speed_us, p.signing_speed_us,
               p.verification_speed_us);
    }

    printf("\nAll timing estimates are approximate on modern x86-64.\n");
    printf("SPHINCS+ verification is fast due to hash-only operations.\n");
    printf("FALCON keygen is slow due to Gaussian sampling over lattices.\n");
}

/* ============================================================
 * Result String Conversion
 * ============================================================ */

const char *sig_result_string(SigResult result) {
    switch (result) {
        case SIG_SUCCESS:                  return "Success";
        case SIG_ERROR_INVALID_PARAMETER:  return "Invalid parameter";
        case SIG_ERROR_KEY_GEN_FAILED:     return "Key generation failed";
        case SIG_ERROR_SIGN_FAILED:        return "Signing failed";
        case SIG_ERROR_VERIFY_FAILED:      return "Verification failed";
        case SIG_ERROR_INSUFFICIENT_BUFFER:return "Insufficient buffer";
        case SIG_ERROR_ALGORITHM_NOT_FOUND:return "Algorithm not found";
        default: return "Unknown error";
    }
}

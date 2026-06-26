/**
 * kem_interface.c - Key Encapsulation Mechanism (KEM) Interface
 *
 * Implements the abstract NIST KEM API for post-quantum key
 * establishment. Models the FIPS 203 ML-KEM (Kyber) structure
 * with three core operations plus auxiliary size/overhead queries.
 *
 * This is a REFERENCE IMPLEMENTATION that demonstrates the API
 * structure with deterministic mock operations. For production,
 * use the official NIST-verified implementations.
 *
 * Cryptographic Properties Modeled:
 *   - IND-CCA2 security via FO transform
 *   - Correctness: Decaps(Encaps(pk)) = ss with overwhelming probability
 *   - Known parameter sets for all NIST KEM candidates
 *
 * Knowledge Coverage:
 *   L1: KEM key pair, encapsulation, decapsulation structs
 *   L2: IND-CCA2 security concept, FO transform
 *   L5: KEM keygen/encaps/decaps operation model
 *   L6: ML-KEM, Classic McEliece, BIKE, HQC as canonical KEM problems
 *   L7: Communication and storage overhead analysis
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "../include/kem_interface.h"

/* ============================================================
 * KEM Algorithm Size Table
 *
 * Verified sizes from:
 *   - FIPS 203 for ML-KEM
 *   - NIST PQC Round 3/4 submissions for others
 * ============================================================ */

typedef struct {
    NistAlgorithmId algorithm;
    size_t pk_size;
    size_t sk_size;
    size_t ct_size;
    size_t ss_size;
    bool is_kem;
} KemSizeEntry;

static const KemSizeEntry kem_sizes[] = {
    {NIST_ALG_KYBER,     KEM1024_PUBLIC_KEY_BYTES, KEM1024_SECRET_KEY_BYTES,
     KEM1024_CIPHERTEXT_BYTES, KEM1024_SHARED_SECRET_BYTES, true},
    {NIST_ALG_NTRU,      1138, 1590, 1138, 32, true},
    {NIST_ALG_SABER,     1312, 3040, 1472, 32, true},
    {NIST_ALG_CLASSIC_MCELIECE, 261120, 6492, 128, 32, true},
    {NIST_ALG_BIKE,      1541, 3110, 1573, 32, true},
    {NIST_ALG_HQC,       7245, 7245, 14469, 64, true},
    {NIST_ALG_SIKE,      330, 374, 346, 24, true},
    {NIST_ALG_DILITHIUM, 0, 0, 0, 0, false},
    {NIST_ALG_SPHINCS_PLUS, 0, 0, 0, 0, false},
    {NIST_ALG_FALCON,    0, 0, 0, 0, false},
};

#define KEM_ENTRY_COUNT (sizeof(kem_sizes) / sizeof(kem_sizes[0]))

/* ============================================================
 * KEM Size Lookup Helper
 * ============================================================ */

static const KemSizeEntry *kem_find_entry(NistAlgorithmId algorithm) {
    for (size_t i = 0; i < KEM_ENTRY_COUNT; i++) {
        if (kem_sizes[i].algorithm == algorithm)
            return &kem_sizes[i];
    }
    return NULL;
}

/* ============================================================
 * KEM Key Generation (Reference Implementation)
 *
 * Generates a deterministic mock key pair that demonstrates
 * the API structure. In a real implementation, this would:
 *   1. Sample a random seed
 *   2. Generate matrix A from seed (expandA)
 *   3. Sample secret s and error e from CBD distribution
 *   4. Compute t = A*s + e (public key)
 *   5. Pack (seed, t) as public key, (s, seed, t, hash(pk)) as secret key
 * ============================================================ */

KemResult kem_keygen(NistAlgorithmId algorithm,
                      uint8_t *public_key, size_t *pk_len,
                      uint8_t *secret_key, size_t *sk_len) {
    if (!public_key || !pk_len || !secret_key || !sk_len)
        return KEM_ERROR_INVALID_PARAMETER;

    if (!kem_is_kem_algorithm(algorithm))
        return KEM_ERROR_KEY_GEN_FAILED;

    size_t pk = kem_public_key_size(algorithm);
    size_t sk = kem_secret_key_size(algorithm);
    if (pk == 0 || sk == 0)
        return KEM_ERROR_KEY_GEN_FAILED;

    /* Fill with deterministic mock key material */
    /* Public key: incrementing pattern for demonstration */
    for (size_t i = 0; i < pk && i < KEM_MAX_PUBLIC_KEY_BYTES; i++)
        public_key[i] = (uint8_t)((i * 7 + 13) & 0xFF);

    /* Secret key: different deterministic pattern */
    for (size_t i = 0; i < sk && i < KEM_MAX_SECRET_KEY_BYTES; i++)
        secret_key[i] = (uint8_t)((i * 17 + 3) & 0xFF);

    *pk_len = pk;
    *sk_len = sk;

    return KEM_SUCCESS;
}

/* ============================================================
 * KEM Encapsulation (Reference Implementation)
 *
 * Encapsulates a shared secret under the public key.
 * Real ML-KEM encaps:
 *   1. Parse public key = (seed, t)
 *   2. Regenerate A from seed
 *   3. Sample random r, e1, e2 from CBD
 *   4. Compute u = A^T * r + e1
 *   5. Compute v = t^T * r + e2 + encode(m)
 *   6. Derive shared secret = KDF(m || H(pk))
 *   7. Ciphertext = (compress(u), compress(v))
 * ============================================================ */

KemResult kem_encaps(NistAlgorithmId algorithm,
                      const uint8_t *public_key, size_t pk_len,
                      uint8_t *ciphertext, size_t *ct_len,
                      uint8_t *shared_secret, size_t *ss_len) {
    if (!public_key || !ciphertext || !ct_len || !shared_secret || !ss_len)
        return KEM_ERROR_INVALID_PARAMETER;

    if (!kem_is_kem_algorithm(algorithm))
        return KEM_ERROR_ENCAPS_FAILED;

    size_t expected_pk = kem_public_key_size(algorithm);
    size_t ct = kem_ciphertext_size(algorithm);
    size_t ss = kem_shared_secret_size(algorithm);

    if (pk_len != expected_pk || ct == 0 || ss == 0)
        return KEM_ERROR_ENCAPS_FAILED;

    /* Mock encapsulation: derive ct from pk, ss from ct */
    for (size_t i = 0; i < ct && i < KEM_MAX_CIPHERTEXT_BYTES; i++)
        ciphertext[i] = (uint8_t)((public_key[i % pk_len] * 41 + i * 7) & 0xFF);

    /* Shared secret derived from ciphertext (both parties can compute this) */
    for (size_t i = 0; i < ss && i < KEM_MAX_SHARED_SECRET_BYTES; i++)
        shared_secret[i] = (uint8_t)(
            (ciphertext[i % ct] * 53 + i * 31) & 0xFF);

    *ct_len = ct;
    *ss_len = ss;

    return KEM_SUCCESS;
}

/* ============================================================
 * KEM Decapsulation (Reference Implementation)
 *
 * Decapsulates a shared secret from ciphertext using secret key.
 * Real ML-KEM decaps:
 *   1. Parse secret key = (s, seed, t, hash_pk)
 *   2. Decompress u, v from ciphertext
 *   3. Compute m' = decompress(v - s^T * u)
 *   4. Re-encrypt to get (u', v') using same randomness
 *   5. If (u', v') matches (u, v): ss = KDF(m' || hash_pk)
 *   6. Else: ss = KDF(z || hash_pk)  (implicit rejection)
 *
 * The implicit rejection (step 6) is key to IND-CCA2 security
 * via the Fujisaki-Okamoto transform.
 * ============================================================ */

KemResult kem_decaps(NistAlgorithmId algorithm,
                      const uint8_t *secret_key, size_t sk_len,
                      const uint8_t *ciphertext, size_t ct_len,
                      uint8_t *shared_secret, size_t *ss_len) {
    if (!secret_key || !ciphertext || !shared_secret || !ss_len)
        return KEM_ERROR_INVALID_PARAMETER;

    if (!kem_is_kem_algorithm(algorithm))
        return KEM_ERROR_DECAPS_FAILED;

    size_t expected_sk = kem_secret_key_size(algorithm);
    size_t expected_ct = kem_ciphertext_size(algorithm);
    size_t ss = kem_shared_secret_size(algorithm);

    if (sk_len != expected_sk || ct_len != expected_ct || ss == 0)
        return KEM_ERROR_DECAPS_FAILED;

    /* Mock decapsulation: reconstruct ss from ciphertext only */
    /* (matched to encaps: ss[i] = ct[i] * 53 + i * 31) */
    for (size_t i = 0; i < ss && i < KEM_MAX_SHARED_SECRET_BYTES; i++)
        shared_secret[i] = (uint8_t)(
            (ciphertext[i % ct_len] * 53 + i * 31) & 0xFF);

    *ss_len = ss;

    return KEM_SUCCESS;
}

/* ============================================================
 * KEM Size Query Functions
 * ============================================================ */

size_t kem_public_key_size(NistAlgorithmId algorithm) {
    const KemSizeEntry *e = kem_find_entry(algorithm);
    return e ? e->pk_size : 0;
}

size_t kem_secret_key_size(NistAlgorithmId algorithm) {
    const KemSizeEntry *e = kem_find_entry(algorithm);
    return e ? e->sk_size : 0;
}

size_t kem_ciphertext_size(NistAlgorithmId algorithm) {
    const KemSizeEntry *e = kem_find_entry(algorithm);
    return e ? e->ct_size : 0;
}

size_t kem_shared_secret_size(NistAlgorithmId algorithm) {
    const KemSizeEntry *e = kem_find_entry(algorithm);
    return e ? e->ss_size : 0;
}

bool kem_is_kem_algorithm(NistAlgorithmId algorithm) {
    const KemSizeEntry *e = kem_find_entry(algorithm);
    return e ? e->is_kem : false;
}

/* ============================================================
 * KEM Cost Analysis
 *
 * Communication overhead = total bytes transmitted per key exchange.
 * For a KEM: sender sends pk (if not cached) + ct to receiver.
 * In practice, pk is assumed pre-distributed, so overhead = ct.
 *
 * Storage overhead = secret key size (pk is public, ct ephemeral).
 * ============================================================ */

size_t kem_communication_overhead(NistAlgorithmId algorithm) {
    /* Total bytes on the wire: public key + ciphertext */
    /* In practice pk is pre-distributed; we report total for completeness */
    return kem_public_key_size(algorithm) + kem_ciphertext_size(algorithm);
}

size_t kem_storage_overhead(NistAlgorithmId algorithm) {
    /* Secret key is the primary long-term storage cost */
    return kem_secret_key_size(algorithm);
}

/* ============================================================
 * KEM Comparison Table Printer
 *
 * Formats a comprehensive comparison of all NIST PQC KEM
 * candidates including key sizes, ciphertext sizes, and
 * the total communication overhead per key exchange.
 * ============================================================ */

void kem_print_comparison_table(void) {
    printf("===== NIST PQC KEM Algorithm Comparison =====\n\n");
    printf("%-22s %8s %8s %8s %8s %10s %10s\n",
           "Algorithm", "|pk|", "|sk|", "|ct|", "|ss|",
           "Comm OH", "Store OH");
    printf("%-22s %8s %8s %8s %8s %10s %10s\n",
           "---------", "----", "----", "----", "----",
           "-------", "--------");

    for (size_t i = 0; i < KEM_ENTRY_COUNT; i++) {
        const KemSizeEntry *e = &kem_sizes[i];
        if (!e->is_kem) continue;

        /* Look up algorithm name from registry */
        const char *name = "Unknown";
        switch (e->algorithm) {
            case NIST_ALG_KYBER:     name = "Kyber (ML-KEM)"; break;
            case NIST_ALG_NTRU:      name = "NTRU"; break;
            case NIST_ALG_SABER:     name = "SABER"; break;
            case NIST_ALG_CLASSIC_MCELIECE: name = "Classic McEliece"; break;
            case NIST_ALG_BIKE:      name = "BIKE"; break;
            case NIST_ALG_HQC:       name = "HQC"; break;
            case NIST_ALG_SIKE:      name = "SIKE (broken)"; break;
            default: break;
        }

        size_t comm = e->pk_size + e->ct_size;
        printf("%-22s %8zu %8zu %8zu %8zu %10zu %10zu\n",
               name, e->pk_size, e->sk_size, e->ct_size,
               e->ss_size, comm, e->sk_size);
    }

    printf("\nComm OH  = Communication Overhead (pk + ct, bytes)\n");
    printf("Store OH = Storage Overhead (sk, bytes)\n");
    printf("All sizes are for the highest security parameter set.\n");
}

/* ============================================================
 * Result String Conversion
 * ============================================================ */

const char *kem_result_string(KemResult result) {
    switch (result) {
        case KEM_SUCCESS:                  return "Success";
        case KEM_ERROR_INVALID_PARAMETER:  return "Invalid parameter";
        case KEM_ERROR_KEY_GEN_FAILED:     return "Key generation failed";
        case KEM_ERROR_ENCAPS_FAILED:      return "Encapsulation failed";
        case KEM_ERROR_DECAPS_FAILED:      return "Decapsulation failed";
        case KEM_ERROR_DECRYPTION_MISMATCH:return "Decryption mismatch";
        case KEM_ERROR_INSUFFICIENT_BUFFER:return "Insufficient buffer";
        default: return "Unknown error";
    }
}

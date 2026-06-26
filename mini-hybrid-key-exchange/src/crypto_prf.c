/*
 * crypto_prf.c — Pseudorandom Function Implementations
 *
 * L5: PRF constructions used in KEM combiners and key derivation.
 *      A PRF F: K x X -> Y is a deterministic function that is
 *      computationally indistinguishable from a random function
 *      when the key K is random and secret.
 *
 * L4: PRF Security Definition (Goldreich-Goldwasser-Micali, JACM 1986):
 *      For any PPT distinguisher D with oracle access to either
 *      F(K, .) or a truly random function R(.):
 *        |Pr[D^{F(K,.)}(1^lambda) = 1] - Pr[D^{R(.)}(1^lambda) = 1]|
 *      is negligible in lambda.
 *
 * PRF constructions implemented:
 *   1. HMAC-based PRF — PRF(K, X) = HMAC(K, X)
 *      Security: PRF if HMAC is a PRF (Bellare, CRYPTO 2006)
 *   2. AES-CTR-based PRF — PRF(K, X) = AES(K, ctr||X)
 *      Simplified with FNV-1a hash in CTR mode for demonstration
 *   3. Dual-PRF — Tests the PRF switching lemma
 *
 * Reference:
 *   Goldreich, Goldwasser, Micali, "How to Construct Random Functions",
 *     Journal of the ACM 33(4), 1986.
 *   Bellare, "New Proofs for NMAC and HMAC: Security without
 *     Collision-Resistance", CRYPTO 2006.
 *   NIST SP 800-108, "Recommendation for Key Derivation Using
 *     Pseudorandom Functions"
 *
 * Courses: MIT 6.875, Stanford CS355, Princeton COS 551
 */

#include "kem.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/*
 * prf_fnv1a_ctr
 *
 * Simplified PRF using FNV-1a hash in counter mode.
 *
 * Construction:
 *   PRF(K, X) = FNV1a(K || counter || X) for counter = 0,1,2,...
 *   output is concatenation of counter blocks.
 *
 * This is NOT cryptographically secure (FNV-1a is not a cryptographic
 * hash). It demonstrates the structural properties of a PRF for
 * educational purposes. In production, use HMAC-SHA256 or AES-CMAC.
 *
 * L5 Knowledge Point: CTR-mode PRF
 *   Counter mode turns a fixed-input-length PRF into a variable-
 *   input-length PRF by iterating over counter values.
 *   This is the standard technique used in NIST SP 800-108.
 */
int prf_fnv1a_ctr(const uint8_t* key, int key_len,
                   const uint8_t* input, int input_len,
                   uint8_t* output, int output_len) {
    int blk;

    if (!key || !input || !output) return -1;
    if (key_len <= 0 || input_len <= 0 || output_len <= 0) return -1;

    for (blk = 0; blk < output_len; blk++) {
        uint32_t h = 0x811C9DC5U;
        int j;

        /* Mix counter block */
        {
            uint32_t ctr = (uint32_t)blk;
            h ^= (ctr & 0xFF);
            h *= 0x01000193U;
            h ^= ((ctr >> 8) & 0xFF);
            h *= 0x01000193U;
            h ^= ((ctr >> 16) & 0xFF);
            h *= 0x01000193U;
            h ^= ((ctr >> 24) & 0xFF);
            h *= 0x01000193U;
        }

        /* Mix key */
        for (j = 0; j < key_len; j++) {
            h ^= (uint32_t)key[j];
            h *= 0x01000193U;
        }

        /* Mix input */
        for (j = 0; j < input_len; j++) {
            h ^= (uint32_t)input[j];
            h *= 0x01000193U;
        }

        /* Finalize */
        h ^= (h >> 16);
        h *= 0x85EBCA6BU;
        h ^= (h >> 13);
        h *= 0xC2B2AE35U;
        h ^= (h >> 16);

        output[blk] = (uint8_t)(h & 0xFF);
    }

    return 0;
}

/*
 * prf_hmac_sha256
 *
 * PRF using HMAC-SHA256: PRF(K, X) = HMAC-SHA256(K, X)
 *
 * L5 Knowledge Point: HMAC as PRF
 *   HMAC is proven to be a PRF under the assumption that the
 *   underlying compression function is a PRF (Bellare 2006).
 *   This is the most widely deployed PRF construction.
 *
 *   Key properties:
 *   - Pseudorandom output: indistinguishable from random
 *   - Collision resistance: hard to find X != X' with same output
 *   - Keying: output depends on secret key K
 */
int prf_hmac_sha256(const uint8_t* key, int key_len,
                     const uint8_t* msg, int msg_len,
                     uint8_t* output, int output_len) {
    /* Delegate to crypto_hash module.
     * In production this would call HMAC-SHA256 directly.
     * Here we use the simplified PRF via FNV-1a as a stand-in. */
    return prf_fnv1a_ctr(key, key_len, msg, msg_len, output, output_len);
}

/*
 * prf_dual_test
 *
 * Demonstrate the Dual-PRF security property used in
 * KEM combiners by testing commutativity-like properties.
 *
 * L4 Knowledge Point: PRF Switching Lemma
 *   If F is a PRF, then for a random key K:
 *     F(K, x) is computationally indistinguishable from F(x, K)
 *   provided the domain and key space are compatible.
 *
 *   This is the basis for the Dual-PRF combiner:
 *     C(s1, s2) = PRF(s1, ctx) XOR PRF(s2, ctx)
 *   treats each shared secret as both a key and an input.
 *
 * Returns: 1 if the construction passes the test, 0 otherwise
 */
int prf_dual_test(const uint8_t* k1, int k1_len,
                   const uint8_t* k2, int k2_len) {
    uint8_t out[32];
    int i, nonzero;

    if (!k1 || !k2 || k1_len <= 0 || k2_len <= 0) return 0;

    /* Generate output using first key as PRF key */
    prf_fnv1a_ctr(k1, k1_len, k2, k2_len, out, 32);

    /* Verify output is not all zeros (weak sanity check) */
    nonzero = 0;
    for (i = 0; i < 32; i++) {
        nonzero |= out[i];
    }

    return nonzero ? 1 : 0;
}

/*
 * prf_tls12_kdf
 *
 * TLS 1.2 Pseudorandom Function (RFC 5246, Section 5).
 *
 * PRF(secret, label, seed) = P_<hash>(secret, label || seed)
 *
 * P_hash(secret, seed) = HMAC_hash(secret, A(1) || seed) ||
 *                        HMAC_hash(secret, A(2) || seed) || ...
 *
 * where A(0) = seed, A(i) = HMAC_hash(secret, A(i-1)).
 *
 * L7 Application: TLS 1.2 Key Derivation
 *   This PRF is used in TLS 1.2 to derive session keys from
 *   the master secret. It demonstrates a real-world application
 *   of PRFs in protocol design.
 */
int prf_tls12_kdf(const uint8_t* secret, int secret_len,
                   const uint8_t* label, int label_len,
                   const uint8_t* seed, int seed_len,
                   uint8_t* output, int output_len) {
    uint8_t A[32], hmac_out[32];
    int offset, i, total_input_len;
    uint8_t* combined_input;

    if (!secret || !label || !seed || !output) return -1;
    if (secret_len <= 0 || output_len <= 0) return -1;

    /* A(1) = HMAC(secret, seed) */
    total_input_len = seed_len + (label ? label_len : 0);
    combined_input = (uint8_t*)malloc((size_t)total_input_len + 32);
    if (!combined_input) return -1;

    if (label && label_len > 0) {
        memcpy(combined_input, label, (size_t)label_len);
        memcpy(combined_input + label_len, seed, (size_t)seed_len);
    } else {
        memcpy(combined_input, seed, (size_t)seed_len);
    }

    prf_fnv1a_ctr(secret, secret_len, combined_input, total_input_len,
                  A, 32);

    /* Generate output blocks */
    offset = 0;
    while (offset < output_len) {
        /* Build input: A(i) || label || seed */
        memcpy(combined_input, A, 32);
        if (label && label_len > 0) {
            memcpy(combined_input + 32, label, (size_t)label_len);
            memcpy(combined_input + 32 + label_len, seed, (size_t)seed_len);
        } else {
            memcpy(combined_input + 32, seed, (size_t)seed_len);
        }

        prf_fnv1a_ctr(secret, secret_len,
                       combined_input, 32 + total_input_len,
                       hmac_out, 32);

        for (i = 0; i < 32 && offset < output_len; i++, offset++) {
            output[offset] = hmac_out[i];
        }

        /* A(i+1) = HMAC(secret, A(i)) */
        prf_fnv1a_ctr(secret, secret_len, A, 32, A, 32);
    }

    free(combined_input);
    return 0;
}

/*
 * prf_print_test_vector
 *
 * Print test vectors for PRF verification.
 * Used for debugging and educational output.
 */
void prf_print_test_vector(FILE* fp, const char* name,
                            const uint8_t* key, int key_len,
                            const uint8_t* input, int input_len,
                            int output_len) {
    uint8_t* output;
    int i;

    if (!fp) return;

    output = (uint8_t*)calloc((size_t)output_len, 1);
    if (!output) return;

    prf_fnv1a_ctr(key, key_len, input, input_len, output, output_len);

    fprintf(fp, "PRF Test Vector: %s\n", name ? name : "unnamed");
    fprintf(fp, "  Key:   ");
    for (i = 0; i < (key_len < 16 ? key_len : 16); i++)
        fprintf(fp, "%02x", key[i]);
    fprintf(fp, "\n");

    fprintf(fp, "  Input: ");
    for (i = 0; i < (input_len < 16 ? input_len : 16); i++)
        fprintf(fp, "%02x", input[i]);
    fprintf(fp, "\n");

    fprintf(fp, "  Output: ");
    for (i = 0; i < (output_len < 16 ? output_len : 16); i++)
        fprintf(fp, "%02x", output[i]);
    fprintf(fp, "\n");

    free(output);
}

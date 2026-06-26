/**
 * example_sig.c - NIST PQC Digital Signature Demo
 *
 * Demonstrates the complete signature workflow: keygen, sign, verify.
 * Compares the three standardized signature schemes.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/nist_pqc.h"
#include "../include/signature_interface.h"

int main(void) {
    printf("=== NIST PQC Digital Signature Demo ===\n\n");

    /* Print the comparison table */
    sig_print_comparison_table();
    printf("\n");

    /* Demonstrate ML-DSA (Dilithium) signing */
    printf("--- ML-DSA (Dilithium5) Signature Demo ---\n");

    uint8_t pk[SIG_MAX_PUBLIC_KEY_BYTES];
    uint8_t sk[SIG_MAX_SECRET_KEY_BYTES];
    uint8_t sig[SIG_MAX_SIGNATURE_BYTES];
    size_t pk_len, sk_len, sig_len;

    const char *message = "NIST PQC Standardization: ML-DSA signed this message.";
    size_t msg_len = strlen(message);

    /* Key generation */
    SigResult r = sig_keygen(NIST_ALG_DILITHIUM, pk, &pk_len, sk, &sk_len);
    if (r != SIG_SUCCESS) {
        printf("Keygen failed: %s\n", sig_result_string(r));
        return 1;
    }
    printf("1. Key Generation:\n");
    printf("   Public key:  %zu bytes\n", pk_len);
    printf("   Secret key:  %zu bytes\n", sk_len);

    /* Sign */
    r = sig_sign(NIST_ALG_DILITHIUM, sk, sk_len,
                 (const uint8_t *)message, msg_len, sig, &sig_len);
    if (r != SIG_SUCCESS) {
        printf("Sign failed: %s\n", sig_result_string(r));
        return 1;
    }
    printf("2. Signing:\n");
    printf("   Message:     \"%s\"\n", message);
    printf("   Signature:   %zu bytes\n", sig_len);

    /* Verify (correct signature) */
    r = sig_verify(NIST_ALG_DILITHIUM, pk, pk_len,
                   (const uint8_t *)message, msg_len, sig, sig_len);
    printf("3. Verification (correct): %s\n",
           r == SIG_SUCCESS ? "VALID" : "INVALID");

    /* Verify with wrong message */
    const char *wrong_msg = "This message was NOT signed!";
    r = sig_verify(NIST_ALG_DILITHIUM, pk, pk_len,
                   (const uint8_t *)wrong_msg, strlen(wrong_msg),
                   sig, sig_len);
    printf("4. Verification (forged):  %s\n",
           r != SIG_SUCCESS ? "INVALID (correctly rejected)" : "ERROR: accepted forgery!");

    /* Compare all three standardized signature schemes */
    printf("\n--- Signature Scheme Size Comparison ---\n");
    NistAlgorithmId sigs[] = {
        NIST_ALG_DILITHIUM, NIST_ALG_SPHINCS_PLUS, NIST_ALG_FALCON
    };
    const char *names[] = {
        "ML-DSA (Dilithium5)", "SLH-DSA (SPHINCS+ 256s)", "FN-DSA (FALCON-1024)"
    };

    printf("%-28s %8s %8s %8s %10s\n",
           "Algorithm", "|pk|", "|sig|", "|pk+sig|", "Design");
    printf("%-28s %8s %8s %8s %10s\n",
           "---------", "----", "-----", "--------", "------");

    for (int i = 0; i < 3; i++) {
        size_t pk_sz = sig_public_key_size(sigs[i]);
        size_t sig_sz = sig_signature_size(sigs[i]);
        SignatureProperties p = sig_get_properties(sigs[i]);

        const char *design = "?";
        if (p.uses_fiat_shamir) design = "FSwA";
        else if (!p.requires_gaussian_sampler) design = "Hash";
        else design = "GPV";

        printf("%-28s %8zu %8zu %8zu %10s\n",
               names[i], pk_sz, sig_sz, pk_sz + sig_sz, design);
    }

    /* Overhead for different message sizes */
    printf("\n--- Signature Overhead by Message Size ---\n");
    size_t msg_sizes[] = {32, 256, 1024, 4096, 16384};
    printf("%10s %12s %12s %12s\n",
           "Msg Size", "ML-DSA", "SLH-DSA", "FN-DSA");
    for (int i = 0; i < 5; i++) {
        printf("%10zu %12zu %12zu %12zu\n",
               msg_sizes[i],
               sig_signed_message_overhead(msg_sizes[i], NIST_ALG_DILITHIUM),
               sig_signed_message_overhead(msg_sizes[i], NIST_ALG_SPHINCS_PLUS),
               sig_signed_message_overhead(msg_sizes[i], NIST_ALG_FALCON));
    }

    printf("\n=== Signature Demo Complete ===\n");
    return 0;
}

/**
 * example_kem.c - KEM Key Exchange Demo
 *
 * Demonstrates the complete KEM workflow: keygen, encaps, decaps.
 * Compares sizes across all NIST PQC KEM candidates.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/nist_pqc.h"
#include "../include/kem_interface.h"

int main(void) {
    printf("=== NIST PQC KEM Key Exchange Demo ===\n\n");

    /* Print the comparison table */
    kem_print_comparison_table();
    printf("\n");

    /* Demonstrate a complete KEM key exchange with ML-KEM (Kyber) */
    printf("--- ML-KEM (Kyber) KEM Exchange ---\n");

    uint8_t pk[KEM_MAX_PUBLIC_KEY_BYTES];
    uint8_t sk[KEM_MAX_SECRET_KEY_BYTES];
    uint8_t ct[KEM_MAX_CIPHERTEXT_BYTES];
    uint8_t ss_alice[KEM_MAX_SHARED_SECRET_BYTES];
    uint8_t ss_bob[KEM_MAX_SHARED_SECRET_BYTES];
    size_t pk_len, sk_len, ct_len, ss_len;

    /* Step 1: Alice generates key pair */
    KemResult r = kem_keygen(NIST_ALG_KYBER, pk, &pk_len, sk, &sk_len);
    if (r != KEM_SUCCESS) {
        printf("Keygen failed: %s\n", kem_result_string(r));
        return 1;
    }
    printf("1. Alice generates key pair:\n");
    printf("   Public key:  %zu bytes\n", pk_len);
    printf("   Secret key:  %zu bytes\n", sk_len);

    /* Step 2: Bob encapsulates shared secret under Alice's public key */
    r = kem_encaps(NIST_ALG_KYBER, pk, pk_len, ct, &ct_len, ss_bob, &ss_len);
    if (r != KEM_SUCCESS) {
        printf("Encaps failed: %s\n", kem_result_string(r));
        return 1;
    }
    printf("2. Bob encapsulates shared secret:\n");
    printf("   Ciphertext:      %zu bytes\n", ct_len);
    printf("   Shared secret:   %zu bytes\n", ss_len);

    /* Step 3: Alice decapsulates shared secret from ciphertext */
    r = kem_decaps(NIST_ALG_KYBER, sk, sk_len, ct, ct_len, ss_alice, &ss_len);
    if (r != KEM_SUCCESS) {
        printf("Decaps failed: %s\n", kem_result_string(r));
        return 1;
    }
    printf("3. Alice decapsulates shared secret:\n");
    printf("   Recovered secret: %zu bytes\n", ss_len);

    /* Step 4: Verify shared secrets match */
    if (memcmp(ss_alice, ss_bob, ss_len) == 0) {
        printf("4. Shared secrets MATCH! Key exchange successful.\n");
    } else {
        printf("4. ERROR: Shared secrets DO NOT match!\n");
        return 1;
    }

    /* Overhead analysis */
    size_t comm = kem_communication_overhead(NIST_ALG_KYBER);
    size_t store = kem_storage_overhead(NIST_ALG_KYBER);
    printf("\n--- Overhead Analysis ---\n");
    printf("  Communication overhead: %zu bytes (pk=%zu + ct=%zu)\n",
           comm, kem_public_key_size(NIST_ALG_KYBER),
           kem_ciphertext_size(NIST_ALG_KYBER));
    printf("  Storage overhead:       %zu bytes (secret key)\n", store);

    /* Compare with other KEMs */
    printf("\n--- KEM Candidate Overhead Comparison ---\n");
    NistAlgorithmId kems[] = {
        NIST_ALG_KYBER, NIST_ALG_CLASSIC_MCELIECE,
        NIST_ALG_BIKE, NIST_ALG_HQC
    };
    const char *kem_names[] = {
        "ML-KEM (Kyber)", "Classic McEliece", "BIKE", "HQC"
    };
    printf("%-22s %10s %10s %10s\n", "Algorithm", "Comm OH", "Store OH", "Status");
    printf("%-22s %10s %10s %10s\n", "---------", "--------", "---------", "------");
    for (int i = 0; i < 4; i++) {
        const char *status = "Broken";
        if (kems[i] == NIST_ALG_KYBER) status = "FIPS 203";
        else if (kems[i] != NIST_ALG_SIKE) status = "Round 4";
        printf("%-22s %10zu %10zu %10s\n",
               kem_names[i],
               kem_communication_overhead(kems[i]),
               kem_storage_overhead(kems[i]),
               status);
    }

    printf("\n=== KEM Demo Complete ===\n");
    return 0;
}

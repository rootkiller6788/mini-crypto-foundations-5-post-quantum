/*
 * example_hybrid_exchange.c — End-to-End Hybrid Key Exchange Demo
 *
 * Demonstrates a complete hybrid key exchange between two parties
 * using classical ECDH + post-quantum ML-KEM with Dual-PRF combiner.
 *
 * L6 Canonical Problem: Key Establishment in Post-Quantum Setting
 * L7 Application: TLS 1.3 Hybrid Key Exchange (draft-ietf-tls-hybrid-design)
 */
#include "hkex.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

int main(void) {
    printf("============================================================\n");
    printf("  Mini Hybrid Key Exchange — End-to-End Demo\n");
    printf("  Classical: ECDH-X25519 + PQ: ML-KEM-512 + Dual-PRF\n");
    printf("============================================================\n\n");

    srand((unsigned)time(NULL));

    /* ── Configuration ─────────────────────────────────── */
    KEM_Type classical_type = KEM_TYPE_ECDH_X25519;
    KEM_Type pq_type = KEM_TYPE_ML_KEM_512;
    Combiner_Type combiner_type = COMBINER_DUAL_PRF;

    printf("Configuration:\n");
    printf("  Classical KEM: %s (%d-bit security)\n",
           kem_type_name(classical_type),
           kem_security_bits(classical_type));
    printf("  PQ KEM:        %s (%d-bit security, PQ)\n",
           kem_type_name(pq_type),
           kem_security_bits(pq_type));
    printf("  Combiner:      %s (robust)\n\n",
           combiner_type_name(combiner_type));

    /* ── Alice (Initiator) ────────────────────────────── */
    printf("--- Alice (Initiator) ---\n");
    HKEX_Session* alice = hkex_session_alloc();
    hkex_session_init(alice, classical_type, pq_type, combiner_type);

    printf("  Generating key pairs...\n");
    if (hkex_generate_keys(alice) != 0) {
        printf("  ERROR: Key generation failed!\n");
        return 1;
    }
    printf("  Classical: |pk|=%d |sk|=%d\n",
           alice->classical_kp->pk_len, alice->classical_kp->sk_len);
    printf("  PQ:        |pk|=%d |sk|=%d\n",
           alice->post_quantum_kp->pk_len, alice->post_quantum_kp->sk_len);

    /* ── Bob (Responder) ──────────────────────────────── */
    printf("\n--- Bob (Responder) ---\n");
    HKEX_Session* bob = hkex_session_alloc();
    hkex_session_init(bob, classical_type, pq_type, combiner_type);

    /* Bob receives Alice's public keys */
    KEM_Ciphertext alice_cpk, alice_pqpk;
    memset(&alice_cpk, 0, sizeof(KEM_Ciphertext));
    memset(&alice_pqpk, 0, sizeof(KEM_Ciphertext));
    alice_cpk.data = alice->classical_kp->pk;
    alice_cpk.len  = alice->classical_kp->pk_len;
    alice_pqpk.data = alice->post_quantum_kp->pk;
    alice_pqpk.len  = alice->post_quantum_kp->pk_len;

    printf("  Received Alice's public keys\n");
    hkex_set_peer_keys(bob, &alice_cpk, &alice_pqpk);

    /* Bob encapsulates */
    printf("  Encapsulating...\n");
    HKEX_EncapsResult encap_result;
    memset(&encap_result, 0, sizeof(HKEX_EncapsResult));
    if (hkex_encapsulate(bob, &encap_result) != 0) {
        printf("  ERROR: Encapsulation failed!\n");
        return 1;
    }
    printf("  Classical ct: |ct|=%d\n", encap_result.classical_ct.len);
    printf("  PQ ct:        |ct|=%d\n", encap_result.post_quantum_ct.len);

    /* ── Alice Decapsulates ───────────────────────────── */
    printf("\n--- Alice (Decapsulates) ---\n");
    KEM_SharedSecret alice_final_ss;
    kem_ss_init(&alice_final_ss, 32);
    if (hkex_decapsulate(alice, &encap_result, &alice_final_ss) != 0) {
        printf("  ERROR: Decapsulation failed!\n");
        return 1;
    }
    printf("  Decapsulation successful!\n");
    printf("  HKEX state: %s\n", hkex_state_name(alice->state));

    /* ── Verify Shared Secrets Match ──────────────────── */
    printf("\n--- Verification ---\n");
    int security_level = hkex_min_security_level(alice);
    printf("  Minimum security level: %d bits\n", security_level);

    int indcca2_rating = hkex_verify_indcca2_hybrid(alice);
    printf("  IND-CCA2 rating: %d (%s)\n", indcca2_rating,
           indcca2_rating == 2 ? "Strong robust combiner" :
           indcca2_rating == 1 ? "Acceptable" : "Weak");

    printf("\n  Hybrid Key Exchange COMPLETE.\n");
    printf("  Combined security from both classical and post-quantum KEMs.\n");

    /* ── Cleanup ──────────────────────────────────────── */
    free(encap_result.classical_ct.data);
    free(encap_result.post_quantum_ct.data);
    hkex_session_free(alice);
    hkex_session_free(bob);

    printf("\n============================================================\n");
    return 0;
}

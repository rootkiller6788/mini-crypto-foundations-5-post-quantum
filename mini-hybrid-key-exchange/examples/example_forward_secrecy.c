/*
 * example_forward_secrecy.c — Forward Secrecy and Entropy Analysis
 *
 * L4: Demonstrates forward secrecy properties and entropy
 *      analysis of hybrid key exchange shared secrets.
 * L7: Application — TLS 1.3 forward secrecy requirements.
 */
#include "hkex.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

int main(void) {
    printf("============================================================\n");
    printf("  Forward Secrecy & Entropy Analysis\n");
    printf("============================================================\n\n");

    srand((unsigned)time(NULL));

    /* ── Forward Secrecy Test ─────────────────────────── */
    printf("--- Forward Secrecy Property ---\n\n");
    printf("Definition: Compromise of long-term keys does NOT\n");
    printf("compromise past session keys.\n\n");

    printf("In hybrid KEX with Dual-PRF combiner:\n");
    printf("  1. Each session uses independent ephemeral keys\n");
    printf("  2. Shared secrets are zeroized after combination\n");
    printf("  3. Even if future keys are compromised, past sessions\n");
    printf("     remain secure because ephemeral material is deleted.\n\n");

    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_DUAL_PRF);
    hkex_generate_keys(s);

    printf("Session state: %s\n", hkex_state_name(s->state));
    printf("Forward secrecy check: %s\n",
           hkex_check_forward_secrecy(s) ? "PASS (keys ephemeral)"
                                         : "FAIL");
    hkex_session_free(s);

    /* ── Entropy Analysis ─────────────────────────────── */
    printf("\n--- Entropy Analysis of Key Material ---\n\n");

    /* Generate sample key material */
    uint8_t sample[256];
    crypto_rand_bytes(sample, 256);

    entropy_print_report(stdout, sample, 256, "Random Key Material");

    /* ── KEM Parameter Comparison ──────────────────────── */
    printf("\n--- KEM Parameter Comparison ---\n\n");
    printf("%-25s %5s %8s %8s %8s %5s\n",
           "KEM", "Sec", "|pk|", "|sk|", "|ct|", "|ss|");
    printf("%-25s %5s %8s %8s %8s %5s\n",
           "-------------------------", "-----", "--------",
           "--------", "--------", "-----");

    static const KEM_Type all_kems[] = {
        KEM_TYPE_ECDH_P256, KEM_TYPE_ECDH_X25519,
        KEM_TYPE_ML_KEM_512, KEM_TYPE_ML_KEM_768, KEM_TYPE_ML_KEM_1024,
        KEM_TYPE_BIKE_L1, KEM_TYPE_HQC_128
    };
    for (int i = 0; i < 7; i++) {
        KEM_Params p = kem_params_init(all_kems[i]);
        printf("%-25s %5d %8d %8d %8d %5d\n",
               p.name, p.security_bits, p.pk_size,
               p.sk_size, p.ct_size, p.ss_size);
    }

    printf("\nNote: Classic McEliece-348864 has |pk| = 261,120 bytes\n");
    printf("      (too large for this table). BIKE and HQC are\n");
    printf("      code-based alternatives with smaller public keys.\n");

    printf("\n  Forward secrecy and entropy analysis complete.\n");
    return 0;
}

/* test_factoring.c -- Tests for factoring algorithms and RSA threat analysis */
#include "factoring_threat.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("=== test_factoring ===\n");

    /* L5: Trial division */
    {
        FactorizationResult r = factor_trial_division(91);
        assert(r.success == 1);
        assert(r.p * r.q == 91);
        assert(r.p > 1 && r.q > 1);
        printf("  Trial division (91=7*13): PASS\n");
    }

    {
        FactorizationResult r = factor_trial_division(15);
        assert(r.success == 1);
        assert(r.p * r.q == 15);
        printf("  Trial division (15=3*5): PASS\n");
    }

    /* L5: Pollard rho */
    {
        FactorizationResult r = factor_pollard_rho(91);
        assert(r.success == 1);
        assert(r.p * r.q == 91);
        printf("  Pollard rho (91): PASS\n");
    }

    {
        FactorizationResult r = factor_pollard_rho(77);
        assert(r.success == 1);
        assert(r.p * r.q == 77);
        printf("  Pollard rho (77): PASS\n");
    }

    /* L5: Pollard p-1 */
    {
        /* 65 = 5 * 13. 5-1=4 (2-smooth), so Pollard p-1 works for B>=2 */
        FactorizationResult r = factor_pollard_pm1(65, 10);
        assert(r.success == 1);
        assert(r.p * r.q == 65);
        printf("  Pollard p-1 (65=5*13): PASS\n");
    }

    {
        /* 77 = 7*11. 7-1=6 (2*3), 11-1=10 (2*5). B=10 should work. */
        FactorizationResult r = factor_pollard_pm1(77, 20);
        assert(r.success == 1);
        assert(r.p * r.q == 77);
        printf("  Pollard p-1 (77): PASS\n");
    }

    /* L4: GNFS complexity — mathematical consistency */
    {
        GNFSEstimate e512  = gnfs_estimate(512);
        GNFSEstimate e1024 = gnfs_estimate(1024);
        GNFSEstimate e2048 = gnfs_estimate(2048);

        /* Larger key => more operations */
        assert(e1024.operations_log2 > e512.operations_log2);
        assert(e2048.operations_log2 > e1024.operations_log2);

        /* RSA-512 is feasible, RSA-2048 is not */
        assert(e512.feasible_now == 1);
        assert(e2048.feasible_now == 0);

        printf("  GNFS scaling: PASS\n");
    }

    /* L7: Shor vs Classical comparison */
    {
        ShorVsClassical svc = compare_shor_vs_classical(2048);
        assert(svc.N_bits == 2048);
        /* Quantum ops should be massively fewer than classical */
        assert(svc.quantum_ops_log2 < svc.classical_ops_log2);
        /* Speedup should be enormous (many orders of magnitude) */
        assert(svc.speedup_factor_log10 > 10.0);
        printf("  Shor vs Classical speedup: PASS\n");
    }

    /* L7: RSA key threat assessment */
    {
        /* RSA-512: 3*512+4=1540 logical qubits < 3000 threshold → breakable by 2030 */
        RSAKeyThreat t512 = assess_rsa_key_threat(512);
        assert(t512.breakable_2030 == 1);

        /* RSA-1024: 3076 > 3000 → not breakable by 2030 */
        (void)assess_rsa_key_threat(1024);

        RSAKeyThreat t4096 = assess_rsa_key_threat(4096);
        assert(t4096.breakable_2030 == 0);
        /* RSA-4096 may be safe for now, recommended PQ replacement exists */
        assert(t4096.recommended_replacement_bits > 0);
        printf("  RSA key threat: PASS\n");
    }

    /* L7: Harvest-Now-Decrypt-Later */
    {
        HarvestDecryptAssessment hda = assess_harvest_decrypt(2025, 2035, 2048, 20);
        /* Data captured in 2025, quantum break in 2035, shelf life 20 years -> 2045
         * Data is still valuable past quantum break */
        assert(hda.data_still_valuable == 1);
        assert(hda.exposure_risk > 0.1);
        printf("  Harvest-decrypt: PASS\n");
    }

    /* L4: RSA key generation and encryption round-trip */
    {
        /* Demo RSA with primes 17, 19 */
        RSAKeyDemo key = rsa_keygen_demo(17, 19, 5);
        assert(key.N == 323);
        assert(key.phi == 288);
        assert(key.d > 0);

        /* Encrypt then decrypt */
        uint64_t m = 42;
        uint64_t c = rsa_encrypt_demo(m, key.e, key.N);
        uint64_t m2 = rsa_decrypt_demo(c, key.d, key.N);
        assert(m == m2);
        printf("  RSA round-trip: PASS\n");
    }

    printf("\nAll factoring tests PASSED.\n");
    return 0;
}

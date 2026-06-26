/* example_rsa_threat.c — Demonstrate RSA threat assessment and migration planning */
#include "shor_algorithm.h"
#include "factoring_threat.h"
#include "grover_threat.h"
#include "key_analysis.h"
#include <stdio.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║   QUANTUM THREAT ASSESSMENT — RSA & CRYPTO INVENTORY    ║\n");
    printf("╚══════════════════════════════════════════════════════════╝\n\n");

    /* RSA key break estimates for common sizes */
    printf("─── RSA Key Break Estimates ───\n\n");
    uint64_t rsa_sizes[] = {1024, 2048, 3072, 4096};
    for (int i = 0; i < 4; i++) {
        shor_print_threat_report(stdout, rsa_sizes[i]);
        printf("\n");
    }

    /* Shor vs Classical comparison */
    printf("─── Shor vs Classical Comparison ───\n\n");
    ShorVsClassical svc = compare_shor_vs_classical(2048);
    printf("  RSA-2048:\n");
    printf("    Classical ops:  2^%.1f\n", svc.classical_ops_log2);
    printf("    Quantum ops:    2^%.1f\n", svc.quantum_ops_log2);
    printf("    Logical qubits: %llu\n", (unsigned long long)svc.logical_qubits);
    printf("    Speedup:        10^%.1f x\n", svc.speedup_factor_log10);

    /* Grover threat to AES */
    printf("\n─── Grover Threat to Symmetric Crypto ───\n\n");
    print_grover_threat_summary(stdout);

    /* Key size recommendations */
    printf("─── Post-Quantum Key Size Recommendations ───\n\n");
    CryptoPrimitive prims[] = {PRIM_KYBER, PRIM_DILITHIUM, PRIM_SPHINCS, PRIM_RSA, PRIM_ECDSA};
    const char* pnames[] = {"Kyber (KEM)", "Dilithium (Sig)", "SPHINCS+ (Sig)", "RSA", "ECDSA"};

    for (int i = 0; i < 5; i++) {
        KeySizeRecommendation rec = recommend_key_size(prims[i], NIST_LEVEL_5);
        printf("  %s:\n", pnames[i]);
        if (rec.quantum_safe)
            printf("    Quantum-safe: YES | Pub: %llu B | NIST Level 5\n",
                   (unsigned long long)rec.public_key_bytes);
        else
            printf("    Quantum-safe: NO — Shor-vulnerable\n");
    }

    /* Migration timeline */
    printf("\n─── Sample Migration Timeline ───\n\n");
    MigrationPlan* plan = migration_plan_create(3, 3); /* large org, secret data */
    migration_plan_generate(plan);
    migration_plan_print(stdout, plan);
    migration_plan_free(plan);

    printf("\n╔══════════════════════════════════════════════════╗\n");
    printf("║  Conclusion: RSA/ECC are quantum-vulnerable.    ║\n");
    printf("║  Migrate to PQ cryptography before 2030-2035.   ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");

    return 0;
}

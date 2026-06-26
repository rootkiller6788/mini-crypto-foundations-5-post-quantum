/**
 * example_security.c - NIST Security Levels & Mosca Model Demo
 *
 * Demonstrates the NIST security category framework, Grover speedup
 * analysis, security margin evaluation, and the Mosca key migration
 * timing model for long-term data protection planning.
 */

#include <stdio.h>
#include <string.h>
#include <math.h>
#include "../include/nist_pqc.h"
#include "../include/security_levels.h"

int main(void) {
    printf("=== NIST PQC Security Level Framework Demo ===\n\n");

    /* Print the security category comparison table */
    security_level_print_comparison_table();
    printf("\n");

    /* Compare security categories */
    printf("--- Security Category Comparison ---\n");
    for (int a = 1; a <= 5; a++) {
        for (int b = a + 1; b <= 5; b++) {
            SecurityComparison cmp = security_level_compare_categories(
                (NistSecurityCategory)b, (NistSecurityCategory)a);
            printf("  Cat %d vs Cat %d: Cat %d is stronger by %.1f bits (quantum)\n",
                   b, a, b,
                   cmp.strength_difference);
        }
    }

    /* Security margin analysis for algorithms */
    printf("\n--- Security Margin Analysis ---\n");
    struct {
        NistAlgorithmId id;
        const char *name;
        NistSecurityCategory cat;
        double claimed_quantum;
    } algs[] = {
        {NIST_ALG_KYBER, "ML-KEM (Kyber)", NIST_SECURITY_CAT_5, 136.0},
        {NIST_ALG_DILITHIUM, "ML-DSA (Dilithium)", NIST_SECURITY_CAT_5, 136.0},
        {NIST_ALG_SPHINCS_PLUS, "SLH-DSA (SPHINCS+)", NIST_SECURITY_CAT_5, 128.0},
        {NIST_ALG_CLASSIC_MCELIECE, "Classic McEliece", NIST_SECURITY_CAT_5, 143.0},
        {NIST_ALG_SIKE, "SIKE (BROKEN)", NIST_SECURITY_CAT_1, 0.0},
    };

    printf("  %-22s %8s %10s %12s %s\n",
           "Algorithm", "Claimed", "Required", "Margin", "Assessment");
    printf("  %-22s %8s %10s %12s %s\n",
           "---------", "-------", "--------", "------", "----------");
    for (size_t i = 0; i < sizeof(algs)/sizeof(algs[0]); i++) {
        SecurityMarginAnalysis m = security_level_analyze_margin(
            algs[i].id, algs[i].cat, algs[i].claimed_quantum);
        printf("  %-22s %7.1fb %9.1fb %+11.1fb %s\n",
               algs[i].name,
               m.claimed_quantum_strength,
               m.category_required_strength,
               m.security_margin,
               m.assessment);
    }

    /* Mosca Key Migration Model */
    printf("\n=== Mosca Key Migration Model ===\n\n");
    printf("Model: If data_lifetime + migration_time > quantum_arrival_time,\n");
    printf("       then migration is URGENT (use highest category).\n\n");

    printf("Scenarios:\n");
    printf("  %-35s %8s %8s %8s %12s\n",
           "Scenario", "Lifetime", "Q-Arrive", "Migrate", "Recommend");
    printf("  %-35s %8s %8s %8s %12s\n",
           "--------", "--------", "--------", "-------", "---------");

    struct {
        const char *desc;
        int lifetime;
        int q_arrive;
        int migrate;
    } scenarios[] = {
        {"Short-term web traffic",        2,  15, 2},
        {"TLS certificate (1yr)",         1,  10, 3},
        {"Government document (30yr)",    30, 15, 5},
        {"Medical records (50yr)",        50, 20, 5},
        {"Financial archives (10yr)",     10, 12, 3},
        {"Satellite firmware (20yr)",     20, 18, 4},
        {"Blockchain genesis (100yr)",    100, 20, 5},
    };

    for (size_t i = 0; i < sizeof(scenarios)/sizeof(scenarios[0]); i++) {
        NistSecurityCategory rec = security_level_recommend_for_lifetime(
            scenarios[i].lifetime,
            scenarios[i].q_arrive,
            scenarios[i].migrate);
        printf("  %-35s %8d %8d %8d %12s\n",
               scenarios[i].desc,
               scenarios[i].lifetime,
               scenarios[i].q_arrive,
               scenarios[i].migrate,
               rec == NIST_SECURITY_CAT_5 ? "Cat 5 (MAX)" :
               rec == NIST_SECURITY_CAT_3 ? "Cat 3" :
               rec == NIST_SECURITY_CAT_1 ? "Cat 1" : "?");
    }

    printf("\n=== Security Demo Complete ===\n");
    return 0;
}

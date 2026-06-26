/**
 * example_benchmark.c - PQC Algorithm Performance Benchmarking Demo
 *
 * Demonstrates performance measurement, comparison, ranking,
 * and use-case-based algorithm recommendation.
 */

#include <stdio.h>
#include <string.h>
#include "../include/nist_pqc.h"
#include "../include/performance_metrics.h"

int main(void) {
    printf("=== NIST PQC Performance Benchmark Demo ===\n\n");

    BenchmarkConfig config = perf_default_config();
    printf("Benchmark Config: %d warmup, %d measure iterations\n\n",
           config.warmup_iterations, config.measurement_iterations);

    /* Benchmark all seven algorithms */
    NistAlgorithmId ids[] = {
        NIST_ALG_KYBER, NIST_ALG_DILITHIUM, NIST_ALG_SPHINCS_PLUS,
        NIST_ALG_FALCON, NIST_ALG_CLASSIC_MCELIECE, NIST_ALG_BIKE, NIST_ALG_HQC
    };
    PerformanceResult results[7];
    for (int i = 0; i < 7; i++) {
        results[i] = perf_benchmark_algorithm(ids[i], &config);
    }

    /* Print full performance table */
    perf_print_table(results, 7);
    printf("\n");

    /* Rank by different categories */
    printf("--- Rankings ---\n");
    PerformanceCategory cats[] = {
        PERF_CAT_KEYGEN_SPEED, PERF_CAT_VERIFY_SPEED,
        PERF_CAT_PK_SIZE, PERF_CAT_OVERALL_BALANCE
    };
    const char *cat_names[] = {
        "Keygen Speed", "Verify Speed", "Public Key Size", "Overall Balance"
    };

    for (int c = 0; c < 4; c++) {
        PerformanceRanking rankings[MAX_RANKINGS];
        size_t n = perf_rank_by_category(results, 7, cats[c], rankings);
        printf("\n  Ranked by %s:\n", cat_names[c]);
        printf("  %3s %-28s %10s\n", "Rank", "Algorithm", "Score");
        for (size_t i = 0; i < n && i < 5; i++) {
            printf("  %3zu %-28s %10.1f\n",
                   rankings[i].rank, rankings[i].algorithm_name,
                   rankings[i].score);
        }
    }

    /* Use-case recommendations */
    printf("\n--- Use-Case Recommendations ---\n");
    const char *usecases[] = {
        "iot", "web_server", "signing_ca", "embedded", "bandwidth", "balance"
    };
    for (int u = 0; u < 6; u++) {
        NistAlgorithmId rec = perf_recommend_for_usecase(results, 7, usecases[u]);
        /* Look up name */
        const char *name = "Unknown";
        for (int i = 0; i < 7; i++) {
            if (results[i].algorithm == rec) {
                /* Quick name lookup */
                switch (rec) {
                    case NIST_ALG_KYBER: name = "ML-KEM (Kyber)"; break;
                    case NIST_ALG_DILITHIUM: name = "ML-DSA (Dilithium)"; break;
                    case NIST_ALG_SPHINCS_PLUS: name = "SLH-DSA (SPHINCS+)"; break;
                    case NIST_ALG_FALCON: name = "FN-DSA (FALCON)"; break;
                    case NIST_ALG_CLASSIC_MCELIECE: name = "Classic McEliece"; break;
                    case NIST_ALG_BIKE: name = "BIKE"; break;
                    case NIST_ALG_HQC: name = "HQC"; break;
                    default: break;
                }
                break;
            }
        }
        printf("  %-15s -> %s\n", usecases[u], name);
    }

    /* Pairwise comparison: Kyber vs Dilithium */
    printf("\n--- Pairwise Comparison: Kyber vs Dilithium ---\n");
    PerformanceComparison cmp = perf_compare(&results[0], &results[1]);
    printf("  Speedup (keygen):     %.3fx (Kyber/Dilithium)\n",
           cmp.speedup_keygen);
    printf("  Speedup (encap/sign): %.3fx\n", cmp.speedup_encaps_sign);
    printf("  Speedup (decap/verif):%.3fx\n", cmp.speedup_decaps_verify);
    printf("  Size ratio:           %.3fx\n", cmp.size_overhead_ratio);
    printf("  Recommendation:       %s\n", cmp.recommendation);

    /* Total cost scores */
    printf("\n--- Total Cost Scores (lower = better) ---\n");
    printf("  %-28s %12s\n", "Algorithm", "Cost Score");
    printf("  %-28s %12s\n", "---------", "----------");
    for (int i = 0; i < 7; i++) {
        double score = perf_total_cost_score(&results[i]);
        const char *name = "Unknown";
        switch (results[i].algorithm) {
            case NIST_ALG_KYBER: name = "ML-KEM (Kyber)"; break;
            case NIST_ALG_DILITHIUM: name = "ML-DSA (Dilithium)"; break;
            case NIST_ALG_SPHINCS_PLUS: name = "SLH-DSA (SPHINCS+)"; break;
            case NIST_ALG_FALCON: name = "FN-DSA (FALCON)"; break;
            case NIST_ALG_CLASSIC_MCELIECE: name = "Classic McEliece"; break;
            case NIST_ALG_BIKE: name = "BIKE"; break;
            case NIST_ALG_HQC: name = "HQC"; break;
            default: break;
        }
        printf("  %-28s %12.1f\n", name, score);
    }

    printf("\n=== Benchmark Demo Complete ===\n");
    return 0;
}

/**
 * perf_bench.c - Mini-benchmark runner for NIST PQC algorithms
 *
 * Runs keygen, encaps/sign, and decaps/verify microbenchmarks
 * for all NIST PQC algorithms using mock performance data
 * and computes derived metrics.
 */

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "../include/nist_pqc.h"
#include "../include/performance_metrics.h"

int main(void) {
    printf("=== NIST PQC Microbenchmarks ===\n\n");

    BenchmarkConfig config = perf_default_config();
    config.measurement_iterations = 2000;

    NistAlgorithmId all_ids[] = {
        NIST_ALG_KYBER, NIST_ALG_DILITHIUM, NIST_ALG_SPHINCS_PLUS,
        NIST_ALG_FALCON, NIST_ALG_CLASSIC_MCELIECE,
        NIST_ALG_BIKE, NIST_ALG_HQC
    };
    const char *all_names[] = {
        "ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA",
        "McEliece", "BIKE", "HQC"
    };
    int n_algs = 7;

    /* Run full benchmarks */
    PerformanceResult results[7];
    for (int i = 0; i < n_algs; i++) {
        results[i] = perf_benchmark_algorithm(all_ids[i], &config);
    }

    /* Compute aggregate statistics */
    printf("%-22s %10s %10s %10s %10s %10s %10s\n",
           "Algorithm", "Keygen us", "Op1 us", "Op2 us",
           "|pk|", "|ct/sig|", "Score");
    printf("%-22s %10s %10s %10s %10s %10s %10s\n",
           "---------", "---------", "------", "------",
           "----", "--------", "-----");

    double total_keygen = 0, total_op1 = 0, total_op2 = 0;
    for (int i = 0; i < n_algs; i++) {
        PerformanceResult *r = &results[i];
        double score = perf_total_cost_score(r);
        total_keygen += r->keygen_time_us;
        total_op1 += r->encaps_sign_time_us;
        total_op2 += r->decaps_verify_time_us;
        printf("%-22s %10.1f %10.1f %10.1f %10zu %10zu %10.1f\n",
               all_names[i],
               r->keygen_time_us,
               r->encaps_sign_time_us,
               r->decaps_verify_time_us,
               r->public_key_bytes,
               r->ciphertext_sig_bytes,
               score);
    }

    printf("\n--- Aggregate Statistics ---\n");
    printf("  Average keygen time:        %.1f us\n", total_keygen / n_algs);
    printf("  Average encap/sign time:    %.1f us\n", total_op1 / n_algs);
    printf("  Average decap/verify time:  %.1f us\n", total_op2 / n_algs);

    /* Find fastest in each category */
    PerformanceRanking rankings[MAX_RANKINGS];
    size_t nr;

    PerformanceCategory check_cats[] = {
        PERF_CAT_KEYGEN_SPEED, PERF_CAT_VERIFY_SPEED,
        PERF_CAT_PK_SIZE, PERF_CAT_SIG_SIZE
    };
    const char *check_names[] = {
        "Fastest Keygen", "Fastest Verify",
        "Smallest PK", "Smallest CT/Sig"
    };

    for (int c = 0; c < 4; c++) {
        nr = perf_rank_by_category(results, n_algs, check_cats[c], rankings);
        if (nr > 0) {
            printf("  %-20s: %s (%.1f)\n",
                   check_names[c],
                   rankings[0].algorithm_name,
                   rankings[0].score);
        }
    }

    printf("\n=== Benchmarks Complete ===\n");
    return 0;
}

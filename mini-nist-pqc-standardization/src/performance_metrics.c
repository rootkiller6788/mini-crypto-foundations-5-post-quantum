/**
 * performance_metrics.c - PQC Algorithm Performance Benchmarking
 *
 * Implements framework for measuring and comparing performance
 * of post-quantum cryptographic algorithms across multiple
 * dimensions: timing, size, memory, and use-case fitness.
 *
 * Performance dimensions:
 *   1. Key Generation Time
 *   2. Encapsulation / Signing Time
 *   3. Decapsulation / Verification Time
 *   4. Public Key Size
 *   5. Secret Key Size
 *   6. Ciphertext / Signature Size
 *   7. Peak Memory Usage
 *   8. CPU Cycle Count
 *
 * Use cases for algorithm recommendation:
 *   - IoT / embedded: minimize size and power
 *   - Web servers: fast verification, moderate size
 *   - Certificate authorities: fast signing
 *   - Long-term archival: highest security margin
 *
 * Knowledge Coverage:
 *   L5: Performance benchmarking methodology
 *   L7: Application-driven algorithm selection
 *   L8: Cost-model optimization (advanced)
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "../include/performance_metrics.h"

/* ============================================================
 * Default Benchmark Configuration
 *
 * Sensible defaults for a typical desktop CPU:
 *   - 100 warmup iterations to fill caches and stabilize
 *   - 1000 measurement iterations for statistical significance
 *   - High-resolution timer when available
 * ============================================================ */

BenchmarkConfig perf_default_config(void) {
    BenchmarkConfig config;
    config.warmup_iterations = 100;
    config.measurement_iterations = 1000;
    config.use_rdtsc = false;
    config.use_high_res_timer = true;
    config.output_format = "text";
    return config;
}

/* ============================================================
 * Mock Performance Data
 *
 * Reference performance numbers based on published benchmarks
 * from the NIST PQC process and SUPERCOP/eBACS data.
 * All times in microseconds, measured on modern x86-64 @ 3GHz.
 * ============================================================ */

typedef struct {
    NistAlgorithmId algorithm;
    const char *name;
    CryptographicPrimitive primitive;
    NistSecurityCategory category;
    double keygen_us;
    double op1_us;    /* encaps or sign */
    double op2_us;    /* decaps or verify */
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_sig_bytes;
    size_t ss_bytes;
    size_t peak_mem_kb;
} MockPerfData;

static const MockPerfData mock_data[] = {
    {
        NIST_ALG_KYBER, "ML-KEM-1024 (Kyber)",
        PRIMITIVE_KEM, NIST_SECURITY_CAT_5,
        72.5, 90.3, 80.1,
        1568, 3168, 1568, 32, 48
    },
    {
        NIST_ALG_DILITHIUM, "ML-DSA-87 (Dilithium5)",
        PRIMITIVE_SIGNATURE, NIST_SECURITY_CAT_5,
        120.0, 300.0, 95.0,
        2592, 4864, 4595, 0, 96
    },
    {
        NIST_ALG_SPHINCS_PLUS, "SLH-DSA-256s (SPHINCS+)",
        PRIMITIVE_SIGNATURE, NIST_SECURITY_CAT_5,
        60.0, 15000.0, 700.0,
        64, 128, 29792, 0, 32
    },
    {
        NIST_ALG_FALCON, "FN-DSA-1024 (FALCON)",
        PRIMITIVE_SIGNATURE, NIST_SECURITY_CAT_5,
        8000.0, 2500.0, 120.0,
        1793, 2305, 1280, 0, 256
    },
    {
        NIST_ALG_CLASSIC_MCELIECE, "Classic McEliece-8192128",
        PRIMITIVE_KEM, NIST_SECURITY_CAT_5,
        500000.0, 50.0, 60.0,
        261120, 6492, 128, 32, 1024
    },
    {
        NIST_ALG_BIKE, "BIKE-L3",
        PRIMITIVE_KEM, NIST_SECURITY_CAT_3,
        3500.0, 400.0, 600.0,
        1541, 3110, 1573, 32, 128
    },
    {
        NIST_ALG_HQC, "HQC-256",
        PRIMITIVE_KEM, NIST_SECURITY_CAT_5,
        8000.0, 900.0, 1500.0,
        7245, 7245, 14469, 64, 256
    },
};

#define MOCK_DATA_COUNT (sizeof(mock_data) / sizeof(mock_data[0]))

/* ============================================================
 * Mock Data Lookup
 * ============================================================ */

static const MockPerfData *perf_find_mock(NistAlgorithmId algorithm) {
    for (size_t i = 0; i < MOCK_DATA_COUNT; i++) {
        if (mock_data[i].algorithm == algorithm)
            return &mock_data[i];
    }
    return NULL;
}

/* ============================================================
 * Performance Measurement Functions
 *
 * These use mock data based on published benchmarks. In a real
 * system, these would execute actual cryptographic operations
 * and measure wall-clock time using high-resolution timers.
 * ============================================================ */

PerformanceResult perf_measure_keygen(NistAlgorithmId algorithm,
                                       const BenchmarkConfig *config) {
    PerformanceResult result;
    memset(&result, 0, sizeof(result));

    const MockPerfData *mock = perf_find_mock(algorithm);
    if (!mock) return result;

    result.algorithm = algorithm;
    result.primitive = mock->primitive;
    result.security_category = mock->category;
    result.keygen_time_us = mock->keygen_us;
    result.public_key_bytes = mock->pk_bytes;
    result.secret_key_bytes = mock->sk_bytes;
    result.peak_memory_bytes = mock->peak_mem_kb * 1024;
    result.num_iterations = config ? config->measurement_iterations : 1000;
    result.cpu_model = "Reference (mock data from NIST PQC benchmarks)";
    result.compiler_info = "gcc";
    result.benchmark_timestamp = 0;

    return result;
}

PerformanceResult perf_measure_encaps_sign(NistAlgorithmId algorithm,
                                            const BenchmarkConfig *config) {
    PerformanceResult result;
    memset(&result, 0, sizeof(result));

    const MockPerfData *mock = perf_find_mock(algorithm);
    if (!mock) return result;

    result.algorithm = algorithm;
    result.primitive = mock->primitive;
    result.security_category = mock->category;
    result.encaps_sign_time_us = mock->op1_us;
    result.public_key_bytes = mock->pk_bytes;
    result.ciphertext_sig_bytes = mock->ct_sig_bytes;
    result.peak_memory_bytes = mock->peak_mem_kb * 1024;
    result.num_iterations = config ? config->measurement_iterations : 1000;
    result.cpu_model = "Reference (mock data from NIST PQC benchmarks)";
    result.compiler_info = "gcc";

    return result;
}

PerformanceResult perf_measure_decaps_verify(NistAlgorithmId algorithm,
                                              const BenchmarkConfig *config) {
    PerformanceResult result;
    memset(&result, 0, sizeof(result));

    const MockPerfData *mock = perf_find_mock(algorithm);
    if (!mock) return result;

    result.algorithm = algorithm;
    result.primitive = mock->primitive;
    result.security_category = mock->category;
    result.decaps_verify_time_us = mock->op2_us;
    result.public_key_bytes = mock->pk_bytes;
    result.ciphertext_sig_bytes = mock->ct_sig_bytes;
    result.shared_secret_bytes = mock->ss_bytes;
    result.peak_memory_bytes = mock->peak_mem_kb * 1024;
    result.num_iterations = config ? config->measurement_iterations : 1000;
    result.cpu_model = "Reference (mock data from NIST PQC benchmarks)";
    result.compiler_info = "gcc";

    return result;
}

/* ============================================================
 * Full Algorithm Benchmark
 *
 * Aggregates all three operations into a single PerformanceResult.
 * In a real implementation, this would run keygen, then
 * encaps/sign, then decaps/verify in sequence.
 * ============================================================ */

PerformanceResult perf_benchmark_algorithm(NistAlgorithmId algorithm,
                                            const BenchmarkConfig *config) {
    const MockPerfData *mock = perf_find_mock(algorithm);
    PerformanceResult r1 = perf_measure_keygen(algorithm, config);
    if (!mock) return r1;

    r1.encaps_sign_time_us = mock->op1_us;
    r1.decaps_verify_time_us = mock->op2_us;
    r1.ciphertext_sig_bytes = mock->ct_sig_bytes;
    r1.shared_secret_bytes = mock->ss_bytes;

    return r1;
}

/* ============================================================
 * Performance Comparison
 *
 * Compares two PerformanceResults and computes speedup ratios.
 * Speedup = a_time / b_time. A value > 1 means a is slower.
 * ============================================================ */

PerformanceComparison perf_compare(const PerformanceResult *a,
                                    const PerformanceResult *b) {
    PerformanceComparison cmp;
    memset(&cmp, 0, sizeof(cmp));

    if (!a || !b) return cmp;

    cmp.alg_a = *a;
    cmp.alg_b = *b;

    /* Compute speedup ratios (guard against zero) */
    if (b->keygen_time_us > 0)
        cmp.speedup_keygen = a->keygen_time_us / b->keygen_time_us;
    if (b->encaps_sign_time_us > 0)
        cmp.speedup_encaps_sign = a->encaps_sign_time_us / b->encaps_sign_time_us;
    if (b->decaps_verify_time_us > 0)
        cmp.speedup_decaps_verify = a->decaps_verify_time_us / b->decaps_verify_time_us;

    /* Size ratio */
    size_t a_size = a->public_key_bytes + a->ciphertext_sig_bytes;
    size_t b_size = b->public_key_bytes + b->ciphertext_sig_bytes;
    if (b_size > 0)
        cmp.size_overhead_ratio = (double)a_size / (double)b_size;

    /* Overall: use total cost score for comparison */
    double score_a = perf_total_cost_score(a);
    double score_b = perf_total_cost_score(b);
    cmp.a_is_faster_overall = (score_a < score_b);

    /* Recommendation based on comparison */
    if (cmp.a_is_faster_overall && cmp.size_overhead_ratio < 1.0)
        cmp.recommendation = "First algorithm: faster and smaller";
    else if (!cmp.a_is_faster_overall && cmp.size_overhead_ratio > 1.0)
        cmp.recommendation = "Second algorithm: faster and smaller";
    else if (cmp.a_is_faster_overall)
        cmp.recommendation = "First algorithm: faster (trade-off on size)";
    else
        cmp.recommendation = "Second algorithm: faster (trade-off on size)";

    return cmp;
}

/* ============================================================
 * Performance Ranking
 *
 * Ranks algorithms by a specific performance category using
 * normalized scores (lower = better).
 * ============================================================ */

static int compare_rankings(const void *a, const void *b) {
    const PerformanceRanking *ra = (const PerformanceRanking *)a;
    const PerformanceRanking *rb = (const PerformanceRanking *)b;
    if (ra->score < rb->score) return -1;
    if (ra->score > rb->score) return 1;
    return 0;
}

size_t perf_rank_by_category(const PerformanceResult *results,
                              size_t num_results,
                              PerformanceCategory category,
                              PerformanceRanking *out_rankings) {
    if (!results || !out_rankings || num_results == 0)
        return 0;

    size_t count = num_results < MAX_RANKINGS ? num_results : MAX_RANKINGS;

    /* Assign scores based on category */
    for (size_t i = 0; i < count; i++) {
        out_rankings[i].algorithm_id = results[i].algorithm;
        out_rankings[i].algorithm_name = "Unknown";
        /* Look up name */
        for (size_t j = 0; j < MOCK_DATA_COUNT; j++) {
            if (mock_data[j].algorithm == results[i].algorithm) {
                out_rankings[i].algorithm_name = mock_data[j].name;
                break;
            }
        }

        switch (category) {
            case PERF_CAT_KEYGEN_SPEED:
                out_rankings[i].score = results[i].keygen_time_us;
                break;
            case PERF_CAT_SIGN_SPEED:
                out_rankings[i].score = results[i].encaps_sign_time_us;
                break;
            case PERF_CAT_VERIFY_SPEED:
                out_rankings[i].score = results[i].decaps_verify_time_us;
                break;
            case PERF_CAT_PK_SIZE:
                out_rankings[i].score = (double)results[i].public_key_bytes;
                break;
            case PERF_CAT_SIG_SIZE:
                out_rankings[i].score = (double)results[i].ciphertext_sig_bytes;
                break;
            case PERF_CAT_MEMORY_USAGE:
                out_rankings[i].score = (double)results[i].peak_memory_bytes;
                break;
            case PERF_CAT_OVERALL_BALANCE:
                out_rankings[i].score = perf_total_cost_score(&results[i]);
                break;
            default:
                out_rankings[i].score = 0.0;
                break;
        }
    }

    /* Sort by score ascending (lower = better) */
    qsort(out_rankings, count, sizeof(PerformanceRanking), compare_rankings);

    /* Assign ranks */
    for (size_t i = 0; i < count; i++) {
        out_rankings[i].rank = i + 1;
    }

    return count;
}

/* ============================================================
 * Use Case-Based Recommendation
 *
 * Maps deployment scenarios to performance priorities:
 *
 *   "iot":           Minimize total data size and memory
 *   "web_server":    Fast verification for TLS handshakes
 *   "signing_ca":    Fast signing for certificate issuance
 *   "embedded":      Low memory and code size
 *   "balance":       Balanced across all metrics
 *   "storage":       Minimum key+certificate storage
 *   "bandwidth":     Minimum transmission overhead
 * ============================================================ */

NistAlgorithmId perf_recommend_for_usecase(
    const PerformanceResult *results,
    size_t num_results,
    const char *usecase) {
    if (!results || !usecase || num_results == 0)
        return NIST_ALG_KYBER;  /* Safe default */

    double best_score = 1e18;
    NistAlgorithmId best_id = results[0].algorithm;

    for (size_t i = 0; i < num_results; i++) {
        const PerformanceResult *r = &results[i];
        double score = 0.0;

        /* Scoring weights differ by use case */
        if (strcmp(usecase, "iot") == 0) {
            /* IoT: minimize size, memory, and total bytes */
            score = (double)(r->public_key_bytes + r->ciphertext_sig_bytes
                   + r->secret_key_bytes)
                  + (double)r->peak_memory_bytes / 1024.0
                  + r->keygen_time_us * 0.1;
        } else if (strcmp(usecase, "web_server") == 0) {
            /* Web servers: fast verify, moderate size */
            score = r->decaps_verify_time_us * 10.0
                  + (double)(r->public_key_bytes + r->ciphertext_sig_bytes) * 0.01
                  + r->keygen_time_us * 0.01;
        } else if (strcmp(usecase, "signing_ca") == 0) {
            /* CA: fast signing, large keys acceptable */
            score = r->encaps_sign_time_us * 5.0
                  + (double)r->ciphertext_sig_bytes * 0.001
                  + r->keygen_time_us * 0.1;
        } else if (strcmp(usecase, "embedded") == 0) {
            /* Embedded: minimal memory, everything else secondary */
            score = (double)r->peak_memory_bytes
                  + (double)(r->public_key_bytes + r->secret_key_bytes) * 2.0
                  + r->keygen_time_us * 0.5;
        } else if (strcmp(usecase, "bandwidth") == 0) {
            /* Bandwidth-constrained: minimize transmission */
            score = (double)(r->public_key_bytes + r->ciphertext_sig_bytes);
        } else {
            /* "balance": geometric mean of all metrics */
            score = perf_total_cost_score(r);
        }

        if (score < best_score) {
            best_score = score;
            best_id = r->algorithm;
        }
    }

    return best_id;
}

/* ============================================================
 * Performance Table Printer
 *
 * Formats a comprehensive performance table for all algorithms.
 * ============================================================ */

void perf_print_table(const PerformanceResult *results, size_t num_results) {
    if (!results || num_results == 0) return;

    printf("===== NIST PQC Performance Comparison =====\n\n");
    printf("%-25s %8s %8s %8s %8s %8s %10s\n",
           "Algorithm", "Keygen", "Enc/Sig", "Dec/Ver",
           "|pk|", "|ct/sig|", "Mem(KB)");
    printf("%-25s %8s %8s %8s %8s %8s %10s\n",
           "---------", "------", "-------", "-------",
           "----", "--------", "-------");

    for (size_t i = 0; i < num_results; i++) {
        const PerformanceResult *r = &results[i];
        const char *name = "Unknown";
        for (size_t j = 0; j < MOCK_DATA_COUNT; j++) {
            if (mock_data[j].algorithm == r->algorithm) {
                name = mock_data[j].name;
                break;
            }
        }
        printf("%-25s %7.0fus %7.0fus %7.0fus %8zu %8zu %9zu\n",
               name,
               r->keygen_time_us,
               r->encaps_sign_time_us,
               r->decaps_verify_time_us,
               r->public_key_bytes,
               r->ciphertext_sig_bytes,
               r->peak_memory_bytes / 1024);
    }

    printf("\nTimes are approximate reference values (x86-64, 3GHz).\n");
    printf("For production deployment, benchmark on target hardware.\n");
}

/* ============================================================
 * Total Cost Score
 *
 * Composite score combining all cost factors:
 *   Cost = pk_size + ct_sig_size + 0.5 * sk_size
 *        + 0.01 * (keygen_time + encap_sign_time + decap_verify_time)
 *
 * SK is half-weighted because it is stored, not transmitted.
 * Timing is normalized at 0.01 weight (usec -> score units).
 * Lower score = better overall.
 * ============================================================ */

double perf_total_cost_score(const PerformanceResult *r) {
    if (!r) return 1e18;

    double size_cost = (double)r->public_key_bytes
                     + (double)r->ciphertext_sig_bytes
                     + 0.5 * (double)r->secret_key_bytes;

    double time_cost = 0.01 * (r->keygen_time_us
                             + r->encaps_sign_time_us
                             + r->decaps_verify_time_us);

    return size_cost + time_cost;
}

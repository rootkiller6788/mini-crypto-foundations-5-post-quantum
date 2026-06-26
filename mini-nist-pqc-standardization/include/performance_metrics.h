/**
 * performance_metrics.h ¡ª PQC Algorithm Performance Benchmarking Framework
 *
 * Defines data structures and APIs for measuring and comparing the
 * performance of post-quantum cryptographic algorithms.
 *
 * Performance dimensions measured:
 *   1. Key Generation Time (us/op)
 *   2. Encapsulation/Signing Time (us/op)
 *   3. Decapsulation/Verification Time (us/op)
 *   4. Public Key Size (bytes)
 *   5. Secret Key Size (bytes)
 *   6. Ciphertext/Signature Size (bytes)
 *   7. Memory Usage During Operation (peak bytes)
 *   8. CPU Cycle Count (cycles/op)
 *
 * References:
 *   - NIST PQC performance requirements (Call for Proposals, 2016)
 *   - SUPERCOP benchmarking framework (Bernstein & Lange)
 *   - eBACS: ECRYPT Benchmarking of Cryptographic Systems
 *
 * Course Mapping:
 *   - CMU 15-855 (algorithmic efficiency analysis)
 *   - Berkeley CS278 (computational resource analysis)
 */

#ifndef PERFORMANCE_METRICS_H
#define PERFORMANCE_METRICS_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "nist_pqc.h"

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Performance Measurement Result
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    NistAlgorithmId algorithm;
    CryptographicPrimitive primitive;
    NistSecurityCategory security_category;

    /* Timing (microseconds) */
    double keygen_time_us;
    double encaps_sign_time_us;
    double decaps_verify_time_us;

    /* Sizes (bytes) */
    size_t public_key_bytes;
    size_t secret_key_bytes;
    size_t ciphertext_sig_bytes;
    size_t shared_secret_bytes;

    /* Memory (peak bytes during operation) */
    size_t peak_memory_bytes;

    /* CPU cycles (if available, else 0) */
    uint64_t keygen_cycles;
    uint64_t encaps_sign_cycles;
    uint64_t decaps_verify_cycles;

    /* Benchmark metadata */
    int num_iterations;
    const char *cpu_model;
    const char *compiler_info;
    time_t benchmark_timestamp;
} PerformanceResult;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Performance Comparison Pair
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    PerformanceResult alg_a;
    PerformanceResult alg_b;
    double speedup_keygen;           /* a_time / b_time, >1 means a is slower */
    double speedup_encaps_sign;
    double speedup_decaps_verify;
    double size_overhead_ratio;      /* a_size / b_size */
    bool a_is_faster_overall;
    const char *recommendation;      /* Which is better for what use case */
} PerformanceComparison;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Performance Category
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef enum {
    PERF_CAT_KEYGEN_SPEED,
    PERF_CAT_SIGN_SPEED,
    PERF_CAT_VERIFY_SPEED,
    PERF_CAT_PK_SIZE,
    PERF_CAT_SIG_SIZE,
    PERF_CAT_MEMORY_USAGE,
    PERF_CAT_OVERALL_BALANCE,
    PERF_CAT_COUNT
} PerformanceCategory;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Performance Ranking
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    NistAlgorithmId algorithm_id;
    const char *algorithm_name;
    double score;                    /* Normalized score (lower = better) */
    size_t rank;                     /* 1 = best in category */
} PerformanceRanking;

#define MAX_RANKINGS 20

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * Benchmark Configuration
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

typedef struct {
    int warmup_iterations;           /* Iterations to warm up cache */
    int measurement_iterations;      /* Iterations for actual measurement */
    bool use_rdtsc;                  /* Use RDTSC for cycle counting */
    bool use_high_res_timer;         /* Use high-resolution timer */
    const char *output_format;       /* "text", "csv", "json" */
} BenchmarkConfig;

/* ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤
 * API: Performance Measurement
 * ©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤©¤ */

/**
 * Initialize a benchmark configuration with sensible defaults.
 * Warmup: 100 iterations, Measurement: 1000 iterations.
 * Complexity: O(1)
 */
BenchmarkConfig perf_default_config(void);

/**
 * Measure the performance of a single algorithm's key generation.
 * Returns a partially filled PerformanceResult.
 * Complexity: O(iterations * keygen_time)
 */
PerformanceResult perf_measure_keygen(NistAlgorithmId algorithm,
                                       const BenchmarkConfig *config);

/**
 * Measure encapsulation or signing performance.
 * Complexity: O(iterations * operation_time)
 */
PerformanceResult perf_measure_encaps_sign(NistAlgorithmId algorithm,
                                            const BenchmarkConfig *config);

/**
 * Measure decapsulation or verification performance.
 * Complexity: O(iterations * operation_time)
 */
PerformanceResult perf_measure_decaps_verify(NistAlgorithmId algorithm,
                                              const BenchmarkConfig *config);

/**
 * Run a full performance benchmark on an algorithm.
 * Measures keygen, encap/sign, decap/verify in sequence.
 * Complexity: O(iterations * total_operation_time)
 */
PerformanceResult perf_benchmark_algorithm(NistAlgorithmId algorithm,
                                            const BenchmarkConfig *config);

/**
 * Compare the performance of two algorithms.
 * Returns a PerformanceComparison struct.
 * Complexity: O(1) assuming results already computed
 */
PerformanceComparison perf_compare(const PerformanceResult *a,
                                    const PerformanceResult *b);

/**
 * Rank all algorithms by a specific performance category.
 * Writes up to MAX_RANKINGS entries into out_rankings.
 * Returns number of rankings written.
 * Complexity: O(n log n) where n = number of algorithms
 */
size_t perf_rank_by_category(const PerformanceResult *results,
                              size_t num_results,
                              PerformanceCategory category,
                              PerformanceRanking *out_rankings);

/**
 * Find the best algorithm for a given use case.
 *
 * Use cases:
 *   "iot"           ¡ª Minimize size and memory
 *   "web_server"    ¡ª Fast verification, moderate size
 *   "signing_ca"    ¡ª Fast signing
 *   "embedded"      ¡ª Low memory, small code
 *   "balance"       ¡ª Overall balanced performance
 *
 * Complexity: O(n) where n = number of algorithms
 */
NistAlgorithmId perf_recommend_for_usecase(
    const PerformanceResult *results,
    size_t num_results,
    const char *usecase);

/**
 * Print a formatted performance comparison table.
 * Complexity: O(n) where n = number of algorithms
 */
void perf_print_table(const PerformanceResult *results, size_t num_results);

/**
 * Compute a total communication + storage cost score.
 * Lower is better. Formula:
 *   cost = pk_size + ct_sig_size + 0.5 * sk_size
 * (sk is stored, not transmitted, so half weight)
 * Complexity: O(1)
 */
double perf_total_cost_score(const PerformanceResult *r);

#endif /* PERFORMANCE_METRICS_H */

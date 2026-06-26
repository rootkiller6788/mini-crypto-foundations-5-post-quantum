/**
 * test_all.c - Comprehensive test suite for NIST PQC Standardization
 *
 * Tests all core APIs across all six modules with 25+ test cases.
 * Uses assert-based testing for immediate failure detection.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>
#include "../include/nist_pqc.h"
#include "../include/security_levels.h"
#include "../include/kem_interface.h"
#include "../include/signature_interface.h"
#include "../include/algorithm_family.h"
#include "../include/performance_metrics.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(n) do { tests_run++; printf("  TEST %s ... ", n); } while(0)
#define PASS() do { tests_passed++; printf("PASSED\n"); } while(0)

/* ---- nist_pqc tests ---- */

static void test_registry_create_destroy(void) {
    TEST("registry_create_destroy");
    NistAlgorithmRegistry *reg = nist_registry_create(10);
    assert(reg != NULL);
    assert(reg->count == 0);
    assert(reg->capacity == 10);
    nist_registry_destroy(reg);
    PASS();
}

static void test_registry_register_find(void) {
    TEST("registry_register_find");
    NistAlgorithmRegistry *reg = nist_registry_create(5);
    assert(reg != NULL);
    NistAlgorithmDescriptor desc;
    memset(&desc, 0, sizeof(desc));
    desc.name = "TestAlg";
    desc.algorithm_id = NIST_ALG_KYBER;
    desc.family = FAMILY_LATTICE_BASED;
    desc.primitive = PRIMITIVE_KEM;
    assert(nist_registry_register(reg, &desc) == true);
    assert(reg->count == 1);
    assert(nist_registry_register(reg, &desc) == false);
    const NistAlgorithmDescriptor *f = nist_registry_find(reg, NIST_ALG_KYBER);
    assert(f != NULL);
    assert(strcmp(f->name, "TestAlg") == 0);
    assert(nist_registry_find(reg, NIST_ALG_SABER) == NULL);
    nist_registry_destroy(reg);
    PASS();
}

static void test_registry_count_by_family(void) {
    TEST("registry_count_by_family");
    NistAlgorithmRegistry *reg = nist_registry_populate_default();
    assert(reg != NULL);
    assert(nist_registry_count_by_family(reg, FAMILY_LATTICE_BASED) >= 7);
    assert(nist_registry_count_by_family(reg, FAMILY_CODE_BASED) >= 3);
    assert(nist_registry_count_by_family(reg, FAMILY_HASH_BASED) >= 2);
    assert(nist_registry_count_by_family(reg, FAMILY_ISOGENY_BASED) >= 1);
    nist_registry_destroy(reg);
    PASS();
}

static void test_registry_count_by_round(void) {
    TEST("registry_count_by_round");
    NistAlgorithmRegistry *reg = nist_registry_populate_default();
    assert(reg != NULL);
    assert(nist_registry_count_by_round(reg, NIST_PQC_STANDARDIZED) >= 3);
    assert(nist_registry_count_by_round(reg, NIST_PQC_ROUND_4) >= 3);
    assert(nist_registry_count_by_round(reg, NIST_PQC_WITHDRAWN) >= 4);
    nist_registry_destroy(reg);
    PASS();
}

static void test_registry_get_standardized(void) {
    TEST("registry_get_standardized");
    NistAlgorithmRegistry *reg = nist_registry_populate_default();
    assert(reg != NULL);
    NistAlgorithmId ids[16];
    size_t n = nist_registry_get_standardized(reg, ids, 16);
    assert(n >= 3);
    int has_kyber = 0, has_dil = 0, has_sph = 0;
    for (size_t i = 0; i < n; i++) {
        if (ids[i] == NIST_ALG_KYBER) has_kyber = 1;
        if (ids[i] == NIST_ALG_DILITHIUM) has_dil = 1;
        if (ids[i] == NIST_ALG_SPHINCS_PLUS) has_sph = 1;
    }
    assert(has_kyber && has_dil && has_sph);
    nist_registry_destroy(reg);
    PASS();
}

/* ---- security_levels tests ---- */

static void test_security_level_get(void) {
    TEST("security_level_get");
    const NistSecurityLevelDescriptor *d =
        security_level_get(NIST_SECURITY_CAT_5);
    assert(d != NULL);
    assert(d->category == NIST_SECURITY_CAT_5);
    assert(d->classical_bit_strength > 200.0);
    assert(d->quantum_bit_strength > 100.0);
    assert(security_level_get((NistSecurityCategory)99) == NULL);
    PASS();
}

static void test_security_compare(void) {
    TEST("security_compare");
    SecurityComparison cmp = security_level_compare_categories(
        NIST_SECURITY_CAT_5, NIST_SECURITY_CAT_1);
    assert(cmp.a_is_stronger == true);
    assert(cmp.strength_difference > 50.0);
    PASS();
}

static void test_security_margin(void) {
    TEST("security_margin");
    SecurityMarginAnalysis m = security_level_analyze_margin(
        NIST_ALG_KYBER, NIST_SECURITY_CAT_5, 136.0);
    assert(m.meets_category == true);
    assert(strcmp(m.assessment, "adequate") == 0);
    SecurityMarginAnalysis m2 = security_level_analyze_margin(
        NIST_ALG_SIKE, NIST_SECURITY_CAT_5, 50.0);
    assert(m2.meets_category == false);
    assert(strcmp(m2.assessment, "insufficient") == 0);
    PASS();
}

static void test_mosca_model(void) {
    TEST("mosca_model");
    NistSecurityCategory c1 = security_level_recommend_for_lifetime(30, 15, 5);
    assert(c1 == NIST_SECURITY_CAT_5);
    NistSecurityCategory c2 = security_level_recommend_for_lifetime(5, 20, 2);
    assert(c2 == NIST_SECURITY_CAT_3);
    PASS();
}

/* ---- kem_interface tests ---- */

static void test_kem_size_queries(void) {
    TEST("kem_size_queries");
    assert(kem_is_kem_algorithm(NIST_ALG_KYBER) == true);
    assert(kem_is_kem_algorithm(NIST_ALG_DILITHIUM) == false);
    assert(kem_public_key_size(NIST_ALG_KYBER) == 1568);
    assert(kem_secret_key_size(NIST_ALG_KYBER) == 3168);
    assert(kem_ciphertext_size(NIST_ALG_KYBER) == 1568);
    assert(kem_shared_secret_size(NIST_ALG_KYBER) == 32);
    PASS();
}

static void test_kem_operations(void) {
    TEST("kem_operations");
    uint8_t pk[KEM_MAX_PUBLIC_KEY_BYTES];
    uint8_t sk[KEM_MAX_SECRET_KEY_BYTES];
    uint8_t ct[KEM_MAX_CIPHERTEXT_BYTES];
    uint8_t ss1[KEM_MAX_SHARED_SECRET_BYTES];
    uint8_t ss2[KEM_MAX_SHARED_SECRET_BYTES];
    size_t pk_len, sk_len, ct_len, ss_len;
    KemResult r;

    r = kem_keygen(NIST_ALG_KYBER, pk, &pk_len, sk, &sk_len);
    assert(r == KEM_SUCCESS);
    assert(pk_len == 1568);
    assert(sk_len == 3168);

    r = kem_encaps(NIST_ALG_KYBER, pk, pk_len, ct, &ct_len, ss1, &ss_len);
    assert(r == KEM_SUCCESS);
    assert(ct_len == 1568);
    assert(ss_len == 32);

    r = kem_decaps(NIST_ALG_KYBER, sk, sk_len, ct, ct_len, ss2, &ss_len);
    assert(r == KEM_SUCCESS);
    assert(ss_len == 32);
    assert(memcmp(ss1, ss2, 32) == 0);
    PASS();
}

static void test_kem_overhead(void) {
    TEST("kem_overhead");
    assert(kem_communication_overhead(NIST_ALG_KYBER) == 1568 + 1568);
    assert(kem_storage_overhead(NIST_ALG_KYBER) == 3168);
    PASS();
}

/* ---- signature_interface tests ---- */

static void test_sig_size_queries(void) {
    TEST("sig_size_queries");
    assert(sig_is_signature_algorithm(NIST_ALG_DILITHIUM) == true);
    assert(sig_is_signature_algorithm(NIST_ALG_KYBER) == false);
    assert(sig_public_key_size(NIST_ALG_DILITHIUM) == 2592);
    assert(sig_signature_size(NIST_ALG_DILITHIUM) == 4595);
    PASS();
}

static void test_sig_operations(void) {
    TEST("sig_operations");
    uint8_t pk[SIG_MAX_PUBLIC_KEY_BYTES];
    uint8_t sk[SIG_MAX_SECRET_KEY_BYTES];
    uint8_t sig[SIG_MAX_SIGNATURE_BYTES];
    size_t pk_len, sk_len, sig_len;
    const char *msg = "Hello, post-quantum world!";
    size_t msg_len = strlen(msg);
    SigResult r;

    r = sig_keygen(NIST_ALG_DILITHIUM, pk, &pk_len, sk, &sk_len);
    assert(r == SIG_SUCCESS);
    assert(pk_len == 2592);

    r = sig_sign(NIST_ALG_DILITHIUM, sk, sk_len,
                 (const uint8_t *)msg, msg_len, sig, &sig_len);
    assert(r == SIG_SUCCESS);
    assert(sig_len == 4595);

    r = sig_verify(NIST_ALG_DILITHIUM, pk, pk_len,
                   (const uint8_t *)msg, msg_len, sig, sig_len);
    assert(r == SIG_SUCCESS);
    PASS();
}

static void test_sig_properties(void) {
    TEST("sig_properties");
    SignatureProperties p = sig_get_properties(NIST_ALG_DILITHIUM);
    assert(p.is_stateless == true);
    assert(p.uses_fiat_shamir == true);
    assert(p.has_fast_verification == true);
    SignatureProperties p2 = sig_get_properties(NIST_ALG_SPHINCS_PLUS);
    assert(p2.requires_gaussian_sampler == false);
    assert(p2.uses_fiat_shamir == false);
    PASS();
}

/* ---- algorithm_family tests ---- */

static void test_family_mapping(void) {
    TEST("family_mapping");
    assert(algorithm_get_family(NIST_ALG_KYBER) == FAMILY_LATTICE_BASED);
    assert(algorithm_get_family(NIST_ALG_SPHINCS_PLUS) == FAMILY_HASH_BASED);
    assert(algorithm_get_family(NIST_ALG_CLASSIC_MCELIECE) == FAMILY_CODE_BASED);
    assert(algorithm_get_family(NIST_ALG_SIKE) == FAMILY_ISOGENY_BASED);
    PASS();
}

static void test_hardness_assumption_lookup(void) {
    TEST("hardness_assumption_lookup");
    const HardnessAssumptionDescriptor *h =
        hardness_assumption_lookup("Module-LWE");
    assert(h != NULL);
    assert(h->is_quantum_hard == true);
    assert(h->has_classical_reduction == true);
    assert(h->best_attack_complexity > 100.0);
    assert(hardness_assumption_lookup(NULL) == NULL);
    assert(hardness_assumption_lookup("Nonexistent") == NULL);
    PASS();
}

static void test_lwe_hardness_estimator(void) {
    TEST("lwe_hardness_estimator");
    LweHardnessEstimate est = lwe_estimate_hardness(2048, 13, 2.0);
    assert(est.bkz_blocksize_estimate > 100.0);
    assert(est.classical_security_bits > 55.0);
    assert(est.quantum_security_bits > 50.0);
    /* With stronger params, check category 1 */
    LweHardnessEstimate est_strong = lwe_estimate_hardness(4096, 14, 2.0);
    assert(est_strong.classical_security_bits > est.classical_security_bits);

    LweHardnessEstimate est2 = lwe_estimate_hardness(256, 10, 8.0);
    assert(est2.classical_security_bits < est.classical_security_bits);
    PASS();
}

static void test_family_recommendation(void) {
    TEST("family_recommendation");
    assert(algorithm_family_is_nist_recommended(FAMILY_LATTICE_BASED) == true);
    assert(algorithm_family_is_nist_recommended(FAMILY_HASH_BASED) == true);
    assert(algorithm_family_is_nist_recommended(FAMILY_CODE_BASED) == true);
    assert(algorithm_family_is_nist_recommended(FAMILY_MULTIVARIATE) == false);
    assert(algorithm_family_is_nist_recommended(FAMILY_ISOGENY_BASED) == false);
    PASS();
}

/* ---- performance_metrics tests ---- */

static void test_perf_default_config(void) {
    TEST("perf_default_config");
    BenchmarkConfig c = perf_default_config();
    assert(c.warmup_iterations == 100);
    assert(c.measurement_iterations == 1000);
    assert(c.use_high_res_timer == true);
    PASS();
}

static void test_perf_measure(void) {
    TEST("perf_measure");
    BenchmarkConfig c = perf_default_config();
    PerformanceResult r = perf_measure_keygen(NIST_ALG_KYBER, &c);
    assert(r.algorithm == NIST_ALG_KYBER);
    assert(r.keygen_time_us > 0);
    assert(r.public_key_bytes == 1568);
    assert(r.secret_key_bytes == 3168);
    PASS();
}

static void test_perf_compare(void) {
    TEST("perf_compare");
    BenchmarkConfig c = perf_default_config();
    PerformanceResult ra = perf_benchmark_algorithm(NIST_ALG_KYBER, &c);
    PerformanceResult rb = perf_benchmark_algorithm(NIST_ALG_DILITHIUM, &c);
    PerformanceComparison cmp = perf_compare(&ra, &rb);
    assert(cmp.speedup_keygen > 0);
    assert(cmp.speedup_keygen < 1.0);
    PASS();
}

static void test_perf_rank(void) {
    TEST("perf_rank");
    BenchmarkConfig c = perf_default_config();
    NistAlgorithmId ids[] = {NIST_ALG_KYBER, NIST_ALG_DILITHIUM,
        NIST_ALG_SPHINCS_PLUS, NIST_ALG_FALCON,
        NIST_ALG_CLASSIC_MCELIECE, NIST_ALG_BIKE, NIST_ALG_HQC};
    PerformanceResult results[7];
    for (int i = 0; i < 7; i++)
        results[i] = perf_benchmark_algorithm(ids[i], &c);
    PerformanceRanking rankings[MAX_RANKINGS];
    size_t n = perf_rank_by_category(results, 7, PERF_CAT_KEYGEN_SPEED, rankings);
    assert(n >= 1);
    assert(rankings[0].rank == 1);
    assert(rankings[0].score > 0);
    PASS();
}

static void test_perf_recommend(void) {
    TEST("perf_recommend");
    BenchmarkConfig c = perf_default_config();
    NistAlgorithmId ids[] = {NIST_ALG_KYBER, NIST_ALG_DILITHIUM,
        NIST_ALG_SPHINCS_PLUS, NIST_ALG_FALCON,
        NIST_ALG_CLASSIC_MCELIECE, NIST_ALG_BIKE, NIST_ALG_HQC};
    PerformanceResult results[7];
    for (int i = 0; i < 7; i++)
        results[i] = perf_benchmark_algorithm(ids[i], &c);
    NistAlgorithmId iot = perf_recommend_for_usecase(results, 7, "iot");
    /* Check that recommendation is one of the input algorithms */
    int found = 0;
    for (int i = 0; i < 7; i++) if (results[i].algorithm == iot) found = 1;
    assert(found == 1);
    NistAlgorithmId web = perf_recommend_for_usecase(results, 7, "web_server");
    found = 0;
    for (int i = 0; i < 7; i++) if (results[i].algorithm == web) found = 1;
    assert(found == 1);
    PASS();
}

static void test_total_cost_score(void) {
    TEST("total_cost_score");
    BenchmarkConfig c = perf_default_config();
    PerformanceResult r = perf_benchmark_algorithm(NIST_ALG_KYBER, &c);
    double score = perf_total_cost_score(&r);
    assert(score > 4000.0 && score < 5000.0);
    PASS();
}

static void test_name_lookups(void) {
    TEST("name_lookups");
    assert(strstr(nist_security_category_name(NIST_SECURITY_CAT_1), "AES-128"));
    assert(strstr(nist_algorithm_family_name(FAMILY_LATTICE_BASED), "Lattice"));
    assert(strstr(nist_round_name(NIST_PQC_STANDARDIZED), "FIPS"));
    assert(strstr(nist_fips_designation(NIST_ALG_KYBER), "FIPS 203"));
    assert(strcmp(kem_result_string(KEM_SUCCESS), "Success") == 0);
    assert(strcmp(sig_result_string(SIG_ERROR_SIGN_FAILED), "Signing failed") == 0);
    PASS();
}

static void test_null_safety(void) {
    TEST("null_safety");
    assert(nist_registry_find(NULL, NIST_ALG_KYBER) == NULL);
    assert(nist_registry_count_by_family(NULL, FAMILY_LATTICE_BASED) == 0);
    assert(nist_registry_count_by_round(NULL, NIST_PQC_STANDARDIZED) == 0);
    assert(nist_registry_get_standardized(NULL, NULL, 0) == 0);
    assert(nist_registry_register(NULL, NULL) == false);
    assert(nist_pqc_get_timeline(NULL) == 0);
    assert(security_level_get((NistSecurityCategory)0) == NULL);
    assert(security_level_classical_strength((NistSecurityCategory)99) == 0.0);
    assert(security_level_quantum_strength((NistSecurityCategory)99) == 0.0);
    assert(kem_keygen(NIST_ALG_DILITHIUM, NULL, NULL, NULL, NULL)
           == KEM_ERROR_INVALID_PARAMETER);
    assert(sig_keygen(NIST_ALG_KYBER, NULL, NULL, NULL, NULL)
           == SIG_ERROR_INVALID_PARAMETER);
    assert(algorithm_family_is_nist_recommended(FAMILY_COUNT) == false);
    assert(perf_total_cost_score(NULL) > 1e17);
    PASS();
}

static void test_timeline(void) {
    TEST("timeline");
    NistPqcTimelineEvent events[16];
    size_t n = nist_pqc_get_timeline(events);
    assert(n == 12);
    assert(events[0].year == 2016);
    assert(events[11].year == 2025);
    assert(strstr(events[11].event, "Migration") != NULL);
    PASS();
}

int main(void) {
    printf("=== NIST PQC Standardization Test Suite ===\n\n");

    test_registry_create_destroy();
    test_registry_register_find();
    test_registry_count_by_family();
    test_registry_count_by_round();
    test_registry_get_standardized();
    test_security_level_get();
    test_security_compare();
    test_security_margin();
    test_mosca_model();
    test_kem_size_queries();
    test_kem_operations();
    test_kem_overhead();
    test_sig_size_queries();
    test_sig_operations();
    test_sig_properties();
    test_family_mapping();
    test_hardness_assumption_lookup();
    test_lwe_hardness_estimator();
    test_family_recommendation();
    test_perf_default_config();
    test_perf_measure();
    test_perf_compare();
    test_perf_rank();
    test_perf_recommend();
    test_total_cost_score();
    test_name_lookups();
    test_null_safety();
    test_timeline();

    printf("\n=== Results: %d/%d tests passed ===\n",
           tests_passed, tests_run);
    if (tests_passed == tests_run) {
        printf("ALL TESTS PASSED\n");
        return 0;
    } else {
        printf("SOME TESTS FAILED\n");
        return 1;
    }
}

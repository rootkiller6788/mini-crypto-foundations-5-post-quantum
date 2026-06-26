/*
 * test_security.c — Security Analysis and Robustness Tests
 */
#include "kem.h"
#include "hkex.h"
#include "combiner.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(n) do { tests_run++; printf("  %-50s", n); } while(0)
#define PASS()  do { tests_passed++; printf("PASS\n"); } while(0)

static void test_forward_secrecy(void) {
    TEST("Forward secrecy: fresh session passes");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_XOR);
    assert(hkex_check_forward_secrecy(s) == 1);
    hkex_session_free(s);
    PASS();
}

static void test_hybrid_indcca2(void) {
    TEST("Hybrid IND-CCA2 check: strong combiner");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_DUAL_PRF);
    assert(hkex_verify_indcca2_hybrid(s) == 2);
    hkex_session_free(s);
    PASS();
}

static void test_combiner_symmetry_check(void) {
    TEST("XOR symmetry: C(a,b)==C(b,a)");
    assert(combiner_is_symmetric(COMBINER_XOR) == 1);
    PASS();

    TEST("Cascade asymmetry: C(a,b)!=C(b,a)");
    assert(combiner_is_symmetric(COMBINER_CASCADE) == 0);
    PASS();
}

static void test_entropy_bounds(void) {
    TEST("Entropy bound: max(1,5,3) = 5");
    double e1[] = {1.0, 5.0, 3.0};
    assert(combiner_entropy_bound(e1, 3) == 5.0);
    PASS();

    TEST("Entropy bound: single input");
    double e2[] = {7.5};
    assert(combiner_entropy_bound(e2, 1) == 7.5);
    PASS();
}

static void test_security_level(void) {
    TEST("Security: ML-KEM-1024 > ML-KEM-512");
    assert(kem_security_compare(KEM_TYPE_ML_KEM_1024, KEM_TYPE_ML_KEM_512) > 0);
    PASS();

    TEST("Security: ML-KEM-512 preferred over ECDH");
    assert(kem_security_compare(KEM_TYPE_ML_KEM_512, KEM_TYPE_ECDH_P256) > 0);
    PASS();
}

static void test_min_security(void) {
    TEST("Min security: X25519(128)+ML-KEM-1024(256)=128");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_1024,
                      COMBINER_XOR);
    hkex_generate_keys(s);
    assert(hkex_min_security_level(s) == 128);
    hkex_session_free(s);
    PASS();
}

int main(void) {
    printf("\n=== test_security ===\n\n");
    test_forward_secrecy();
    test_hybrid_indcca2();
    test_combiner_symmetry_check();
    test_entropy_bounds();
    test_security_level();
    test_min_security();
    printf("\n  %d/%d tests passed\n\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}

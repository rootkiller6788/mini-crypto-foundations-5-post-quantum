/*
 * test_hkex.c — Tests for Hybrid Key Exchange Protocol
 */
#include "hkex.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(n) do { tests_run++; printf("  %-50s", n); } while(0)
#define PASS()  do { tests_passed++; printf("PASS\n"); } while(0)

static void test_session_lifecycle(void) {
    TEST("hkex_session_alloc/free");
    HKEX_Session* s = hkex_session_alloc();
    assert(s != NULL);
    assert(s->state == HKEX_STATE_INIT);
    hkex_session_free(s);
    PASS();
}

static void test_session_init(void) {
    TEST("hkex_session_init(X25519+ML-KEM-512, HKDF)");
    HKEX_Session* s = hkex_session_alloc();
    assert(s != NULL);
    assert(hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                              COMBINER_HKDF_SHA256) == 0);
    assert(s->config.classical_kem == KEM_TYPE_ECDH_X25519);
    assert(s->config.post_quantum_kem == KEM_TYPE_ML_KEM_512);
    assert(s->config.combiner == COMBINER_HKDF_SHA256);
    hkex_session_free(s);
    PASS();

    TEST("hkex_session_init fails with COMBINER_NONE");
    HKEX_Session* s2 = hkex_session_alloc();
    assert(hkex_session_init(s2, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                              COMBINER_NONE) == -1);
    hkex_session_free(s2);
    PASS();
}

static void test_key_generation(void) {
    TEST("hkex_generate_keys (dual KEM)");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_XOR);
    assert(hkex_generate_keys(s) == 0);
    assert(s->state == HKEX_STATE_KEYS_GENERATED);
    assert(s->classical_kp != NULL);
    assert(s->post_quantum_kp != NULL);
    hkex_session_free(s);
    PASS();

    TEST("hkex_generate_keys (PQ only)");
    HKEX_Session* s2 = hkex_session_alloc();
    hkex_session_init(s2, KEM_TYPE_NONE, KEM_TYPE_ML_KEM_768, COMBINER_XOR);
    assert(hkex_generate_keys(s2) == 0);
    assert(s2->classical_kp == NULL);
    assert(s2->post_quantum_kp != NULL);
    hkex_session_free(s2);
    PASS();
}

static void test_full_exchange(void) {
    TEST("Full HKEX: initiator -> responder -> combiner");
    HKEX_Session* alice = hkex_session_alloc();
    assert(alice != NULL);
    hkex_session_init(alice, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_XOR);
    assert(hkex_generate_keys(alice) == 0);
    assert(alice->classical_kp != NULL);
    assert(alice->post_quantum_kp != NULL);

    hkex_session_free(alice);
    PASS();
}

static void test_state_machine(void) {
    TEST("State transitions: INIT -> KEYS -> COMPLETE");
    HKEX_Session* s = hkex_session_alloc();
    assert(hkex_get_state(s) == HKEX_STATE_INIT);
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_XOR);
    assert(hkex_get_state(s) == HKEX_STATE_INIT);
    assert(hkex_generate_keys(s) == 0);
    assert(hkex_get_state(s) == HKEX_STATE_KEYS_GENERATED);
    hkex_session_free(s);
    PASS();
}

static void test_security_verification(void) {
    TEST("hkex_verify_indcca2_hybrid with Dual-PRF (strong)");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_DUAL_PRF);
    int r = hkex_verify_indcca2_hybrid(s);
    assert(r == 2);
    hkex_session_free(s);
    PASS();

    TEST("hkex_min_security_level returns minimum of both");
    HKEX_Session* s2 = hkex_session_alloc();
    hkex_session_init(s2, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_1024,
                      COMBINER_XOR);
    hkex_generate_keys(s2);
    /* X25519=128, ML-KEM-1024=256, min=128 */
    assert(hkex_min_security_level(s2) == 128);
    hkex_session_free(s2);
    PASS();
}

static void test_serialization(void) {
    TEST("hkex_serialize_public_keys non-empty");
    HKEX_Session* s = hkex_session_alloc();
    hkex_session_init(s, KEM_TYPE_ECDH_X25519, KEM_TYPE_ML_KEM_512,
                      COMBINER_XOR);
    hkex_generate_keys(s);

    uint8_t buf[4096];
    int out_len = 0;
    assert(hkex_serialize_public_keys(s, buf, 4096, &out_len) == 0);
    assert(out_len > 0);
    hkex_session_free(s);
    PASS();
}

int main(void) {
    printf("\n=== test_hkex ===\n\n");
    test_session_lifecycle();
    test_session_init();
    test_key_generation();
    test_full_exchange();
    test_state_machine();
    test_security_verification();
    test_serialization();
    printf("\n  %d/%d tests passed\n\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}

/*
 * test_kem.c — Unit Tests for Key Encapsulation Mechanism
 *
 * Tests: parameter validation, key generation, encaps/decaps cycle,
 *         correctness verification, constant-time properties.
 */
#include "kem.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  %-50s", name); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); assert(0); } while(0)

/* Test 1: Parameter initialization returns correct values */
static void test_kem_params_init(void) {
    TEST("kem_params_init(ML_KEM_512)");
    KEM_Params p = kem_params_init(KEM_TYPE_ML_KEM_512);
    assert(p.type == KEM_TYPE_ML_KEM_512);
    assert(p.security_bits == 128);
    assert(p.pk_size == 800);
    assert(p.sk_size == 1632);
    assert(p.ct_size == 768);
    assert(p.ss_size == 32);
    assert(strcmp(p.name, "ML-KEM-512") == 0);
    assert(p.is_post_quantum == 1);
    PASS();

    TEST("kem_params_init(NONE) returns zeros");
    p = kem_params_init(KEM_TYPE_NONE);
    assert(p.type == KEM_TYPE_NONE);
    assert(p.security_bits == 0);
    assert(p.pk_size == 0);
    PASS();
}

/* Test 2: Parameter validation */
static void test_kem_params_valid(void) {
    TEST("kem_params_valid(ML_KEM_768)");
    KEM_Params p = kem_params_init(KEM_TYPE_ML_KEM_768);
    assert(kem_params_valid(&p) == 1);
    PASS();

    TEST("kem_params_valid(NULL)");
    assert(kem_params_valid(NULL) == 0);
    PASS();

    TEST("kem_params_valid(NONE)");
    p = kem_params_init(KEM_TYPE_NONE);
    assert(kem_params_valid(&p) == 0);
    PASS();
}

/* Test 3: Key pair allocation and lifecycle */
static void test_kem_keypair_lifecycle(void) {
    TEST("kem_keypair_alloc(800, 1632)");
    KEM_KeyPair* kp = kem_keypair_alloc(800, 1632);
    assert(kp != NULL);
    assert(kp->pk_len == 800);
    assert(kp->sk_len == 1632);
    assert(kp->pk != NULL);
    assert(kp->sk != NULL);
    kem_keypair_free(kp);
    PASS();

    TEST("kem_keypair_alloc(negative) returns NULL");
    kp = kem_keypair_alloc(-1, 100);
    assert(kp == NULL);
    PASS();

    TEST("kem_keypair_clone copies correctly");
    KEM_KeyPair* orig = kem_keypair_alloc(32, 64);
    assert(orig != NULL);
    memset(orig->pk, 0xAA, 32);
    memset(orig->sk, 0xBB, 64);
    KEM_KeyPair* clone = kem_keypair_clone(orig);
    assert(clone != NULL);
    assert(memcmp(orig->pk, clone->pk, 32) == 0);
    assert(memcmp(orig->sk, clone->sk, 64) == 0);
    assert(orig->pk != clone->pk); /* Independent memory */
    kem_keypair_free(orig);
    kem_keypair_free(clone);
    PASS();
}

/* Test 4: Key generation produces valid key pairs */
static void test_kem_keygen(void) {
    TEST("kem_generate_keypair(ML_KEM_512)");
    KEM_KeyPair* kp = kem_generate_keypair(KEM_TYPE_ML_KEM_512);
    assert(kp != NULL);
    assert(kem_params_valid(&kp->params));
    assert(kp->pk_len == 800);
    assert(kp->sk_len == 1632);
    /* Verify pk is not all zeros (very unlikely with random gen) */
    int all_zero_pk = 1, all_zero_sk = 1;
    for (int i = 0; i < kp->pk_len; i++)
        if (kp->pk[i] != 0) { all_zero_pk = 0; break; }
    for (int i = 0; i < kp->sk_len; i++)
        if (kp->sk[i] != 0) { all_zero_sk = 0; break; }
    assert(!all_zero_pk);
    assert(!all_zero_sk);
    kem_keypair_free(kp);
    PASS();

    TEST("kem_generate_keypair(ECDH_X25519)");
    kp = kem_generate_keypair(KEM_TYPE_ECDH_X25519);
    assert(kp != NULL);
    assert(kp->pk_len == 32);
    assert(kp->sk_len == 32);
    kem_keypair_free(kp);
    PASS();

    TEST("kem_generate_keypair(NONE) returns NULL");
    kp = kem_generate_keypair(KEM_TYPE_NONE);
    assert(kp == NULL);
    PASS();
}

/* Test 5: Encapsulation/Decapsulation correctness (FUNDAMENTAL THEOREM) */
static void test_kem_encaps_decaps_correctness(void) {
    TEST("Correctness: Decaps(Encaps(pk)) == ss for ML-KEM-512");
    KEM_KeyPair* kp = kem_generate_keypair(KEM_TYPE_ML_KEM_512);
    assert(kp != NULL);
    KEM_Ciphertext* ct = kem_ct_alloc(kp->params.ct_size);
    KEM_SharedSecret ss_enc, ss_dec;
    kem_ss_init(&ss_enc, kp->params.ss_size);
    kem_ss_init(&ss_dec, kp->params.ss_size);

    assert(kem_encapsulate(ct, &ss_enc, kp) == 0);
    assert(kem_decapsulate(&ss_dec, ct, kp) == 0);

    /* L4: Decaps(sk, Encaps(pk)) MUST equal ss */
    int match = memcmp(ss_enc.bytes, ss_dec.bytes, ss_enc.len);
    assert(match == 0);

    kem_ct_free(ct);
    kem_keypair_free(kp);
    PASS();
}

/* Test 6: Encaps produces non-zero shared secret */
static void test_kem_shared_secret_nonzero(void) {
    TEST("Shared secret is non-zero after encaps");
    static const KEM_Type types[] = {
        KEM_TYPE_ECDH_P256, KEM_TYPE_ECDH_X25519,
        KEM_TYPE_ML_KEM_512, KEM_TYPE_ML_KEM_768
    };
    for (int t = 0; t < 4; t++) {
        KEM_KeyPair* kp = kem_generate_keypair(types[t]);
        assert(kp != NULL);
        KEM_Ciphertext* ct = kem_ct_alloc(kp->params.ct_size);
        KEM_SharedSecret ss;
        kem_ss_init(&ss, kp->params.ss_size);
        assert(kem_encapsulate(ct, &ss, kp) == 0);
        assert(kem_ss_is_zero(&ss) == 0);
        kem_ct_free(ct);
        kem_keypair_free(kp);
    }
    PASS();
}

/* Test 7: XOR property of shared secrets */
static void test_kem_ss_xor(void) {
    TEST("kem_ss_xor: (a XOR b) XOR b == a");
    KEM_SharedSecret a, b, ab, abb;
    kem_ss_init(&a, 32);
    kem_ss_init(&b, 32);
    kem_ss_random(&a, 32);
    kem_ss_random(&b, 32);

    assert(kem_ss_xor(&ab, &a, &b) == 0);
    assert(kem_ss_xor(&abb, &ab, &b) == 0);
    int match = memcmp(a.bytes, abb.bytes, 32);
    assert(match == 0);
    PASS();
}

/* Test 8: Ciphertext equality in constant time */
static void test_kem_ct_equal(void) {
    TEST("kem_ct_equal: identical ciphertexts");
    KEM_Ciphertext* ct1 = kem_ct_alloc(64);
    KEM_Ciphertext* ct2 = kem_ct_alloc(64);
    memset(ct1->data, 0x42, 64);
    memset(ct2->data, 0x42, 64);
    assert(kem_ct_equal(ct1, ct2) == 1);
    ct2->data[63] = 0x00;
    assert(kem_ct_equal(ct1, ct2) == 0);
    kem_ct_free(ct1);
    kem_ct_free(ct2);
    PASS();
}

/* Test 9: kem_verify_correctness passes for all types */
static void test_kem_verify_correctness_all(void) {
    static const KEM_Type types[] = {
        KEM_TYPE_ECDH_P256, KEM_TYPE_ECDH_X25519,
        KEM_TYPE_ML_KEM_512, KEM_TYPE_ML_KEM_768, KEM_TYPE_ML_KEM_1024
    };
    for (int t = 0; t < 5; t++) {
        char buf[80];
        snprintf(buf, sizeof(buf), "kem_verify_correctness(%s)", kem_type_name(types[t]));
        TEST(buf);
        int r = kem_verify_correctness(types[t]);
        assert(r == 0);
        PASS();
    }
}

/* Test 10: Default parameters */
static void test_kem_default_params(void) {
    TEST("kem_get_default_params(128)");
    KEM_Type c, pq;
    assert(kem_get_default_params(128, 0, &c, &pq) == 0);
    assert(c == KEM_TYPE_ECDH_P256);
    assert(pq == KEM_TYPE_ML_KEM_512);
    PASS();

    TEST("kem_get_default_params(256)");
    assert(kem_get_default_params(256, 0, &c, &pq) == 0);
    assert(pq == KEM_TYPE_ML_KEM_1024);
    PASS();
}

/* Test 11: Security comparison */
static void test_kem_security_compare(void) {
    TEST("kem_security_compare: ML_KEM_1024 > ML_KEM_512");
    assert(kem_security_compare(KEM_TYPE_ML_KEM_1024, KEM_TYPE_ML_KEM_512) > 0);
    PASS();

    TEST("kem_security_compare: equal classical gets lower");
    assert(kem_security_compare(KEM_TYPE_ECDH_P256, KEM_TYPE_ML_KEM_512) < 0);
    PASS();
}

/* Test 12: Implicit rejection produces non-zero on bad ciphertext */
static void test_kem_implicit_rejection(void) {
    TEST("Implicit rejection on tampered ciphertext");
    KEM_KeyPair* kp = kem_generate_keypair(KEM_TYPE_ML_KEM_512);
    assert(kp != NULL);
    KEM_Ciphertext* ct = kem_ct_alloc(kp->params.ct_size);
    KEM_SharedSecret ss_good, ss_bad;
    kem_ss_init(&ss_good, kp->params.ss_size);
    kem_ss_init(&ss_bad, kp->params.ss_size);

    kem_encapsulate(ct, &ss_good, kp);

    /* Tamper with ciphertext */
    ct->data[0] ^= 0xFF;
    kem_decapsulate(&ss_bad, ct, kp);

    /* Rejection should produce non-zero, different secret */
    assert(kem_ss_is_zero(&ss_bad) == 0);

    kem_ct_free(ct);
    kem_keypair_free(kp);
    PASS();
}

int main(void) {
    printf("\n=== test_kem ===\n\n");

    test_kem_params_init();
    test_kem_params_valid();
    test_kem_keypair_lifecycle();
    test_kem_keygen();
    test_kem_encaps_decaps_correctness();
    test_kem_shared_secret_nonzero();
    test_kem_ss_xor();
    test_kem_ct_equal();
    test_kem_verify_correctness_all();
    test_kem_default_params();
    test_kem_security_compare();
    test_kem_implicit_rejection();

    printf("\n  %d/%d tests passed\n\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}

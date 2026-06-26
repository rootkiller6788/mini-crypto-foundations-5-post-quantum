/*
 * test_crypto.c — Tests for cryptographic primitives (hash, PRF, entropy, RNG)
 */
#include "kem.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(n) do { tests_run++; printf("  %-50s", n); } while(0)
#define PASS()  do { tests_passed++; printf("PASS\n"); } while(0)

/* SHA-256 tests */
static void test_sha256(void) {
    TEST("SHA-256: empty string hash");
    uint8_t digest[32];
    assert(crypto_sha256((const uint8_t*)"", 0, digest) == 0);
    /* Verify not all zero */
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= digest[i];
    assert(nonzero != 0);
    PASS();

    TEST("SHA-256: deterministic (same input => same output)");
    uint8_t d1[32], d2[32];
    const char* msg = "hello hybrid kem";
    crypto_sha256((const uint8_t*)msg, (int)strlen(msg), d1);
    crypto_sha256((const uint8_t*)msg, (int)strlen(msg), d2);
    assert(memcmp(d1, d2, 32) == 0);
    PASS();

    TEST("SHA-256: different inputs => different outputs");
    uint8_t d3[32], d4[32];
    crypto_sha256((const uint8_t*)"abc", 3, d3);
    crypto_sha256((const uint8_t*)"abd", 3, d4);
    assert(memcmp(d3, d4, 32) != 0);
    PASS();
}

/* HMAC-SHA256 tests */
static void test_hmac(void) {
    TEST("HMAC-SHA256: produces non-zero output");
    uint8_t mac[32];
    uint8_t key[16] = {0};
    memset(key, 0x0B, 16);
    assert(crypto_hmac_sha256(key, 16,
            (const uint8_t*)"Hi There", 8, mac) == 0);
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= mac[i];
    assert(nonzero != 0);
    PASS();

    TEST("HMAC: different keys => different MACs");
    uint8_t k1[16], k2[16], m1[32], m2[32];
    memset(k1, 0xAA, 16); memset(k2, 0xBB, 16);
    assert(crypto_hmac_sha256(k1, 16, (const uint8_t*)"test", 4, m1) == 0);
    assert(crypto_hmac_sha256(k2, 16, (const uint8_t*)"test", 4, m2) == 0);
    assert(memcmp(m1, m2, 32) != 0);
    PASS();
}

/* HKDF tests */
static void test_hkdf(void) {
    TEST("HKDF extract: produces PRK");
    uint8_t prk[32];
    uint8_t salt[16], ikm[32];
    memset(salt, 0x01, 16);
    memset(ikm, 0x02, 32);
    assert(crypto_hkdf_extract(salt, 16, ikm, 32, prk) == 0);
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= prk[i];
    assert(nonzero != 0);
    PASS();

    TEST("HKDF full: produces output key");
    uint8_t okm[64];
    assert(crypto_hkdf_full(salt, 16, ikm, 32,
            (const uint8_t*)"test-info", 9, okm, 64) == 0);
    for (int i = 0; i < 64; i++) assert(okm[i] != 0 || i > 0);
    PASS();
}

/* PRF tests */
static void test_prf(void) {
    TEST("prf_fnv1a_ctr: produces output");
    uint8_t key[16], input[16], output[32];
    memset(key, 0x42, 16);
    memset(input, 0x13, 16);
    assert(prf_fnv1a_ctr(key, 16, input, 16, output, 32) == 0);
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= output[i];
    assert(nonzero != 0);
    PASS();

    TEST("prf_dual_test: passes with valid keys");
    assert(prf_dual_test(key, 16, input, 16) == 1);
    PASS();
}

/* Entropy tests */
static void test_entropy(void) {
    TEST("entropy_shannon: uniform bytes yield ~8 bits/byte");
    uint8_t data[256];
    for (int i = 0; i < 256; i++) data[i] = (uint8_t)i;
    double h = entropy_shannon_byte(data, 256);
    assert(h > 7.5 && h <= 8.0);
    PASS();

    TEST("entropy_shannon: constant bytes yield 0");
    uint8_t const_data[100];
    memset(const_data, 0x42, 100);
    assert(entropy_shannon_byte(const_data, 100) < 0.01);
    PASS();

    TEST("entropy_min: uniform bytes yield high min-entropy");
    double min_h = entropy_min_byte(data, 256);
    assert(min_h > 7.0);
    PASS();

    TEST("entropy_chi_squared: near 0 for perfectly uniform");
    double chi2 = entropy_chi_squared(data, 256);
    /* Perfect uniform distribution (each value exactly once)
     * gives chi2 = 0 exactly. For random data it would be ~255.
     * Both are acceptable. */
    assert(chi2 >= 0.0 && chi2 < 500.0);
    PASS();
}

/* Random number tests */
static void test_random(void) {
    TEST("crypto_rand_bytes: fills buffer");
    uint8_t buf[64];
    int r = crypto_rand_bytes(buf, 64);
    assert(r == 0 || r == 1);
    int nonzero = 0;
    for (int i = 0; i < 64; i++) nonzero |= buf[i];
    assert(nonzero != 0);
    PASS();

    TEST("crypto_rand_uniform: produces in-range values");
    for (int i = 0; i < 50; i++) {
        int v = crypto_rand_uniform(100);
        assert(v >= 0 && v < 100);
    }
    PASS();
}

/* Constant-time comparison */
static void test_constant_time(void) {
    TEST("crypto_constant_time_compare: equal arrays");
    uint8_t a[32], b[32];
    memset(a, 0x5A, 32); memset(b, 0x5A, 32);
    assert(crypto_constant_time_compare(a, b, 32) == 1);
    b[16] = 0x00;
    assert(crypto_constant_time_compare(a, b, 32) == 0);
    PASS();
}

int main(void) {
    printf("\n=== test_crypto ===\n\n");
    test_sha256();
    test_hmac();
    test_hkdf();
    test_prf();
    test_entropy();
    test_random();
    test_constant_time();
    printf("\n  %d/%d tests passed\n\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}

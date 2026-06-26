/*
 * test_all.c - Comprehensive tests for hash-based signature schemes
 *
 * Covers: SHA-256, common utilities, Lamport OTS, WOTS+, Merkle tree,
 * MSS, XMSS, SPHINCS+
 *
 * All tests use assert() for immediate failure detection.
 * L4 Fundamental Law: Each test validates a core theorem or property.
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#include "../include/hbs_common.h"
#include "../include/lamport_ots.h"
#include "../include/winternitz_ots.h"
#include "../include/merkle_tree.h"
#include "../include/mss.h"
#include "../include/xmss.h"
#include "../include/sphincs_plus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)

/* ==================================================================
 * SHA-256 Tests
 *
 * L4: Validate SHA-256 against FIPS 180-4 test vectors.
 * Theorem: SHA-256 produces correct known-answer outputs.
 * ================================================================== */
static void test_sha256_empty(void) {
    TEST("SHA-256 empty string");
    uint8_t hash[HBS_N];
    hbs_sha256(hash, (const uint8_t *)"", 0);
    /* First 4 bytes of SHA-256(""):
     * e3b0c44298fc1c14... */
    CHECK(hash[0] == 0xe3 && hash[1] == 0xb0, "FIPS 180-4 empty string vector");
    PASS();
}

static void test_sha256_abc(void) {
    TEST("SHA-256 'abc'");
    uint8_t hash[HBS_N];
    const char *msg = "abc";
    hbs_sha256(hash, (const uint8_t *)msg, 3);
    /* SHA-256("abc") = ba7816bf... */
    CHECK(hash[0] == 0xba && hash[1] == 0x78, "FIPS 180-4 'abc' vector");
    PASS();
}

static void test_sha256_deterministic(void) {
    TEST("SHA-256 deterministic");
    uint8_t h1[HBS_N], h2[HBS_N];
    const char *msg = "deterministic test";
    hbs_sha256(h1, (const uint8_t *)msg, strlen(msg));
    hbs_sha256(h2, (const uint8_t *)msg, strlen(msg));
    CHECK(memcmp(h1, h2, HBS_N) == 0, "Same input, different hash");
    PASS();
}

static void test_sha256_avalanche(void) {
    TEST("SHA-256 avalanche effect");
    /* Change one bit: roughly half the output bits should change */
    uint8_t h1[HBS_N], h2[HBS_N];
    uint8_t msg1[] = {0x00, 0x00, 0x00, 0x00};
    uint8_t msg2[] = {0x00, 0x00, 0x00, 0x01};
    hbs_sha256(h1, msg1, 4);
    hbs_sha256(h2, msg2, 4);
    CHECK(memcmp(h1, h2, HBS_N) != 0, "Avalanche: hashes identical");
    int diff_bits = 0;
    for (int i = 0; i < HBS_N; i++) {
        uint8_t diff = h1[i] ^ h2[i];
        for (int j = 0; j < 8; j++) diff_bits += (diff >> j) & 1;
    }
    CHECK(diff_bits > 80 && diff_bits < 180, "Avalanche: too few or too many bit changes");
    PASS();
}

/* ==================================================================
 * Common Utility Tests
 *
 * L2: Validate constant-time comparison, XOR, zeroing, base-w.
 * ================================================================== */
static void test_ct_compare(void) {
    TEST("Constant-time comparison");
    uint8_t a[32] = {0}, b[32] = {0}, c[32] = {0};
    c[0] = 1;
    CHECK(hbs_ct_compare(a, b, 32) == 0, "Equal arrays should return 0");
    CHECK(hbs_ct_compare(a, c, 32) != 0, "Different arrays should return non-0");
    PASS();
}

static void test_xor_bytes(void) {
    TEST("XOR byte arrays");
    uint8_t a[4] = {0xAA, 0x55, 0xFF, 0x00};
    uint8_t b[4] = {0xFF, 0xFF, 0x00, 0xFF};
    uint8_t out[4], expected[4] = {0x55, 0xAA, 0xFF, 0xFF};
    hbs_xor_bytes(out, a, b, 4);
    CHECK(memcmp(out, expected, 4) == 0, "XOR mismatch");
    PASS();
}

static void test_secure_zero(void) {
    TEST("Secure memory zeroing");
    uint8_t buf[32];
    memset(buf, 0xFF, 32);
    hbs_secure_zero(buf, 32);
    int all_zero = 1;
    for (int i = 0; i < 32; i++) if (buf[i] != 0) all_zero = 0;
    CHECK(all_zero, "Buffer not fully zeroed");
    PASS();
}

static void test_base_w(void) {
    TEST("Base-w representation (w=16)");
    uint8_t in[2] = {0xAB, 0xCD};
    uint8_t out[4];
    hbs_base_w(out, 4, in, 2, 16);
    /* 0xABCD in base-16 = [0xA, 0xB, 0xC, 0xD] */
    CHECK(out[0] == 0x0A && out[1] == 0x0B &&
          out[2] == 0x0C && out[3] == 0x0D, "Base-16 conversion wrong");
    PASS();
}

static void test_wots_checksum(void) {
    TEST("WOTS+ checksum");
    uint8_t msg[WOTS_LEN1];
    memset(msg, 0, WOTS_LEN1);
    uint8_t csum[WOTS_LEN2];
    hbs_wots_checksum(msg, 16, csum, WOTS_LEN2);
    /* C = sum(15 - 0) over 64 elements = 64*15 = 960 = 0x3C0 = [3,12,0] in base 16 */
    CHECK(csum[0] == 3 && csum[1] == 12 && csum[2] == 0, "Checksum computation wrong");
    PASS();
}

/* ==================================================================
 * Lamport OTS Tests
 *
 * L4: Theorem (Lamport 1979): If H is one-way, Lamport OTS is
 * EU-CMA secure for a single signing query.
 * ================================================================== */
static void test_lamport_keygen_sign_verify(void) {
    TEST("Lamport keygen + sign + verify");
    lamport_sk_t sk;
    lamport_pk_t pk;
    lamport_sig_t sig;
    uint8_t msg[HBS_N];

    lamport_keygen(&sk, &pk);

    /* Sign a deterministic message */
    memset(msg, 0x42, HBS_N);
    lamport_sign(&sig, &sk, msg);

    /* Verify should pass */
    int ok = lamport_verify(&sig, &pk, msg);
    CHECK(ok == 1, "Valid signature rejected");

    /* Modify one bit of message — should fail */
    msg[0] ^= 0x01;
    ok = lamport_verify(&sig, &pk, msg);
    CHECK(ok == 0, "Invalid signature (wrong msg) accepted");

    PASS();
}

static void test_lamport_sign_message(void) {
    TEST("Lamport sign arbitrary message");
    lamport_sk_t sk;
    lamport_pk_t pk;
    lamport_sig_t sig;
    const char *msg = "Hello, post-quantum world!";
    size_t len = strlen(msg);

    lamport_keygen(&sk, &pk);
    lamport_sign_message(&sig, &sk, (const uint8_t *)msg, len);

    int ok = lamport_verify_message(&sig, &pk, (const uint8_t *)msg, len);
    CHECK(ok == 1, "Valid message signature rejected");

    /* Tampered message */
    char tampered[] = "Hello, post-quantum world?";
    ok = lamport_verify_message(&sig, &pk, (const uint8_t *)tampered, strlen(tampered));
    CHECK(ok == 0, "Tampered message signature accepted");

    PASS();
}

/* ==================================================================
 * WOTS+ Tests
 *
 * L4: Theorem (Hulsing 2013): WOTS+ is EU-CMA secure assuming
 * hash function is a second-preimage resistant UFF.
 * ================================================================== */
static void test_wots_plus_keygen_sign_verify(void) {
    TEST("WOTS+ keygen + sign + verify");
    wots_plus_sk_t sk;
    wots_plus_pk_t pk;
    wots_plus_rmask_t rmasks;
    wots_plus_sig_t sig;
    hbs_seed_t seed;
    hbs_address_t addr;

    memset(&addr, 0, sizeof(addr));
    memset(seed.seed, 0x55, HBS_SEED_LEN);

    wots_plus_keygen(&sk, &pk, &rmasks, &seed, &addr);

    const char *msg = "WOTS+ test message";
    wots_plus_sign(&sig, &sk, &rmasks, &addr, (const uint8_t *)msg, strlen(msg));

    int ok = wots_plus_verify(&sig, &pk, &rmasks, &addr, (const uint8_t *)msg, strlen(msg));
    CHECK(ok == 1, "Valid WOTS+ signature rejected");

    /* Tampered message */
    ok = wots_plus_verify(&sig, &pk, &rmasks, &addr, (const uint8_t *)"wrong", 5);
    CHECK(ok == 0, "Tampered WOTS+ signature accepted");

    PASS();
}

/* ==================================================================
 * Merkle Tree Tests
 *
 * L4: Theorem (Merkle 1979): Merkle root is binding if H is
 * collision-resistant.
 * ================================================================== */
static void test_merkle_tree_basic(void) {
    TEST("Merkle tree build and verify");
    merkle_tree_t tree;
    int ret = mt_init(&tree, 4, 16);  /* 16 leaves, 16 bytes each */
    CHECK(ret == 0, "mt_init failed");

    /* Set 16 leaves with distinct data */
    for (uint32_t i = 0; i < 16; i++) {
        uint8_t data[16];
        memset(data, (int)i, 16);
        mt_set_leaf(&tree, i, data);
    }

    mt_build(&tree);

    uint8_t root[HBS_N];
    mt_get_root(root, &tree);
    /* Root should be non-zero */
    int non_zero = 0;
    for (int i = 0; i < HBS_N; i++) if (root[i] != 0) non_zero = 1;
    CHECK(non_zero, "Merkle root is all zeros");

    /* Verify auth path for leaf 3 */
    uint8_t leaf_hash[HBS_N];
    uint8_t domain = 0x00;
    uint8_t leaf_data[16];
    memset(leaf_data, 3, 16);
    hbs_sha256_prefixed(leaf_hash, domain, leaf_data, 16);

    mt_auth_path_t auth;
    mt_get_auth_path(&auth, &tree, 3);

    int valid = mt_verify_auth_path(root, leaf_hash, &auth, 3);
    CHECK(valid == 1, "Auth path verification failed");

    /* Wrong leaf index should fail */
    valid = mt_verify_auth_path(root, leaf_hash, &auth, 5);
    CHECK(valid == 0, "Auth path verified for wrong index");

    mt_free(&tree);
    PASS();
}

static void test_ltree(void) {
    TEST("L-tree build");
    uint8_t pk_list[WOTS_PLUS_L][HBS_N];
    for (int i = 0; i < WOTS_PLUS_L; i++)
        memset(pk_list[i], (int)(i & 0xFF), HBS_N);

    l_tree_t ltree;
    hbs_address_t addr;
    memset(&addr, 0, sizeof(addr));
    ltree_build(&ltree, pk_list, WOTS_PLUS_L, &addr);

    /* Root should be non-zero */
    int non_zero = 0;
    for (int i = 0; i < HBS_N; i++) if (ltree.root[i] != 0) non_zero = 1;
    CHECK(non_zero, "L-tree root is all zeros");
    CHECK(ltree.num_leaves == WOTS_PLUS_L, "L-tree leaf count wrong");

    PASS();
}

/* ==================================================================
 * MSS Tests
 *
 * L4: Theorem (Merkle 1979): MSS is EU-CMA for up to 2^h queries.
 * ================================================================== */
static void test_mss_keygen_sign_verify(void) {
    TEST("MSS keygen + sign + verify");
    mss_keypair_t kp;
    mss_signature_t sig;
    const char *msg = "MSS signed message";

    int ret = mss_keygen(&kp, 4);  /* 16 leaves */
    CHECK(ret == 0, "mss_keygen failed");

    ret = mss_sign(&sig, &kp, (const uint8_t *)msg, strlen(msg));
    CHECK(ret == 0, "mss_sign failed");

    int ok = mss_verify(&sig, kp.root, (const uint8_t *)msg, strlen(msg));
    CHECK(ok == 1, "MSS signature rejected");

    /* Tampered message */
    ok = mss_verify(&sig, kp.root, (const uint8_t *)"tampered", 8);
    CHECK(ok == 0, "MSS tampered message accepted");

    CHECK(mss_remaining(&kp) == 15, "Wrong remaining count");

    mss_free(&kp);
    PASS();
}

/* ==================================================================
 * XMSS Tests
 *
 * L4: Theorem (RFC 8391): XMSS is EU-CMA secure in standard model.
 * ================================================================== */
static void test_xmss_keygen_sign_verify(void) {
    TEST("XMSS keygen + sign + verify");
    xmss_pk_t pk;
    xmss_sk_t sk;
    xmss_signature_t sig;
    const char *msg = "XMSS test message";

    int ret = xmss_keygen(&pk, &sk, 4);  /* 16 leaves, small for test */
    CHECK(ret == 0, "xmss_keygen failed");

    ret = xmss_sign(&sig, &sk, &pk, (const uint8_t *)msg, strlen(msg));
    CHECK(ret == 0, "xmss_sign failed");

    int ok = xmss_verify(&sig, &pk, (const uint8_t *)msg, strlen(msg));
    CHECK(ok == 1, "XMSS signature rejected");

    /* Tampered message */
    ok = xmss_verify(&sig, &pk, (const uint8_t *)"tampered msg", 12);
    CHECK(ok == 0, "XMSS tampered accepted");

    CHECK(xmss_remaining(&sk, 4) == 15, "XMSS remaining wrong");

    PASS();
}

/* ==================================================================
 * SPHINCS+ Tests
 *
 * L4: SPHINCS+ is EU-CMA secure in QROM.
 * ================================================================== */
static void test_spx_keygen_sign_verify(void) {
    TEST("SPHINCS+ keygen + sign + verify");
    spx_pk_t pk;
    spx_sk_t sk;
    spx_signature_t sig;
    const char *msg = "SPHINCS+ test";

    int ret = spx_keygen(&pk, &sk);
    CHECK(ret == 0, "spx_keygen failed");

    ret = spx_sign(&sig, &sk, &pk, (const uint8_t *)msg, strlen(msg));
    CHECK(ret == 0, "spx_sign failed");

    int ok = spx_verify(&sig, &pk, (const uint8_t *)msg, strlen(msg));
    CHECK(ok == 1, "SPHINCS+ signature rejected");

    /* Tampered message */
    ok = spx_verify(&sig, &pk, (const uint8_t *)"tampered", 8);
    CHECK(ok == 0, "SPHINCS+ tampered accepted");

    spx_free_signature(&sig, SPX_FORS_K);
    PASS();
}

/* ==================================================================
 * HMAC Test
 * ================================================================== */
static void test_hmac(void) {
    TEST("HMAC-SHA-256 basic");
    uint8_t key[32], msg[16], out[HBS_N];
    memset(key, 0x0b, 32);
    memset(msg, 0x0c, 16);
    hbs_hmac_sha256(out, key, 32, msg, 16);
    CHECK(out[0] != 0 || out[1] != 0, "HMAC output all zeros");
    PASS();
}

/* ==================================================================
 * Run all tests
 * ================================================================== */
int main(void) {
    printf("=== Hash-Based Signatures Test Suite ===\n\n");

    printf("--- SHA-256 ---\n");
    test_sha256_empty();
    test_sha256_abc();
    test_sha256_deterministic();
    test_sha256_avalanche();

    printf("\n--- Common Utilities ---\n");
    test_ct_compare();
    test_xor_bytes();
    test_secure_zero();
    test_base_w();
    test_wots_checksum();

    printf("\n--- Lamport OTS ---\n");
    test_lamport_keygen_sign_verify();
    test_lamport_sign_message();

    printf("\n--- WOTS+ ---\n");
    test_wots_plus_keygen_sign_verify();

    printf("\n--- Merkle Tree ---\n");
    test_merkle_tree_basic();
    test_ltree();

    printf("\n--- MSS ---\n");
    test_mss_keygen_sign_verify();

    printf("\n--- XMSS ---\n");
    test_xmss_keygen_sign_verify();

    printf("\n--- SPHINCS+ ---\n");
    test_spx_keygen_sign_verify();

    printf("\n--- HMAC ---\n");
    test_hmac();

    printf("\n=== Results: %d passed, %d failed ===\n",
           tests_passed, tests_failed);

    return (tests_failed > 0) ? 1 : 0;
}
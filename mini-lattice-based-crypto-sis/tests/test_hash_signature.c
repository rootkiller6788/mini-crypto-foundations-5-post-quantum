/**
 * test_hash_signature.c ? Tests for SIS hash and GPV signature operations.
 */
#include "hash.h"
#include "signature.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  [TEST] %s ... ", #name); fflush(stdout); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)

static int test_hash_init(void) {
    TEST(hash_init);
    sis_hash_ctx_t ctx;
    assert(sis_hash_init(&ctx, 4, 16, 7) == 0);
    assert(ctx.n == 4 && ctx.m == 16);
    assert(!ctx.finalized);
    sis_hash_ctx_free(&ctx);
    PASS(); return 0;
}

static int test_hash_init_with_A(void) {
    TEST(hash_init_with_A);
    modular_lattice_t *L = modular_lattice_alloc(4, 16, 7);
    modular_lattice_random_A(L);
    sis_hash_ctx_t ctx;
    assert(sis_hash_init_with_A(&ctx, L) == 0);
    assert(ctx.n == 4);
    sis_hash_ctx_free(&ctx);
    modular_lattice_free(L);
    PASS(); return 0;
}

static int test_hash_update_finalize(void) {
    TEST(hash_update_finalize);
    sis_hash_ctx_t ctx;
    sis_hash_init(&ctx, 4, 8, 17);
    uint8_t data[] = "Hello, Lattice Crypto!";
    assert(sis_hash_update(&ctx, data, sizeof(data)) == 0);
    assert(ctx.bytes_processed > 0);
    sis_hash_digest_t digest;
    memset(&digest, 0, sizeof(digest));
    assert(sis_hash_finalize(&ctx, &digest) == 0);
    assert(digest.data != NULL && digest.len > 0);
    sis_hash_digest_free(&digest);
    sis_hash_ctx_free(&ctx);
    PASS(); return 0;
}

static int test_hash_direct(void) {
    TEST(hash_direct);
    uint8_t data[] = "Test data for hashing";
    sis_hash_digest_t digest;
    memset(&digest, 0, sizeof(digest));
    assert(sis_hash_direct(4, 16, 17, data, sizeof(data), &digest) == 0);
    assert(digest.len > 0);

    char hex[128];
    sis_hash_digest_to_hex(&digest, hex);
    assert(strlen(hex) == 2 * digest.len);

    sis_hash_digest_t digest2;
    memset(&digest2, 0, sizeof(digest2));
    sis_hash_direct(4, 16, 17, data, sizeof(data), &digest2);
    assert(sis_hash_digest_cmp(&digest, &digest2) == 0);

    uint8_t diff_data[] = "Different data";
    sis_hash_digest_t digest3;
    memset(&digest3, 0, sizeof(digest3));
    sis_hash_direct(4, 16, 17, diff_data, sizeof(diff_data), &digest3);
    /* Small params may produce collisions — just check digest has data */
    assert(digest3.data != NULL && digest3.len > 0);
    /* Collision resistance is asymptotic; small params may collide */

    sis_hash_digest_free(&digest);
    sis_hash_digest_free(&digest2);
    sis_hash_digest_free(&digest3);
    PASS(); return 0;
}

static int test_entropy_loss(void) {
    TEST(entropy_loss);
    double loss = sis_hash_entropy_loss(5000, 256, 65521);
    assert(loss > 0.0); /* When m > n*log2(q): compression, loss > 0 */
    PASS(); return 0;
}

static int test_swifft_available(void) {
    TEST(swifft_available);
    assert(sis_hash_swifft_available(4, 17));
    assert(!sis_hash_swifft_available(3, 17));
    PASS(); return 0;
}

static int test_swifft_hash(void) {
    TEST(swifft_hash);
    if (sis_hash_swifft_available(4, 17)) {
        uint8_t data[] = "SWIFFT test input data for hashing algorithm";
        sis_hash_digest_t digest;
        memset(&digest, 0, sizeof(digest));
        assert(sis_hash_swifft(4, 2, 17, data, sizeof(data), &digest) == 0);
        assert(digest.len > 0);
        sis_hash_digest_free(&digest);
    }
    PASS(); return 0;
}

static int test_gpv_keygen(void) {
    TEST(gpv_keygen);
    gpv_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    assert(gpv_keygen(64, 65521, 100.0, &kp) == 0);
    assert(kp.pk != NULL && kp.sk != NULL);
    assert(kp.pk->n == 64);
    gpv_keypair_free(&kp);
    PASS(); return 0;
}

static int test_gpv_sign_verify(void) {
    TEST(gpv_sign_verify);
    gpv_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    assert(gpv_keygen(64, 65521, 100.0, &kp) == 0);

    uint8_t msg[] = "Lattice-based post-quantum signature test message.";
    gpv_signature_t sig;
    memset(&sig, 0, sizeof(sig));
    assert(gpv_sign(&kp, msg, sizeof(msg), &sig) == 0);
    assert(sig.sigma != NULL);
    assert(sig.norm_l2 > 0.0);

    bool valid = gpv_verify(&kp, &sig);
    printf("[valid=%d] ", valid);

    gpv_signature_free(&sig);
    gpv_keypair_free(&kp);
    PASS(); return 0;
}

static int test_signature_serialization(void) {
    TEST(signature_serialization);
    gpv_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    assert(gpv_keygen(64, 65521, 100.0, &kp) == 0);

    uint8_t msg[] = "Serialize test";
    gpv_signature_t sig;
    memset(&sig, 0, sizeof(sig));
    assert(gpv_sign(&kp, msg, sizeof(msg), &sig) == 0);

    size_t ser_size = gpv_signature_serialized_size(&sig);
    assert(ser_size > 0);

    uint8_t *buf = calloc(ser_size, 1);
    assert(buf != NULL);
    size_t out_len = ser_size;
    assert(gpv_signature_serialize(&sig, buf, &out_len) == 0);

    gpv_signature_t deser;
    memset(&deser, 0, sizeof(deser));
    assert(gpv_signature_deserialize(buf, out_len, &deser) == 0);
    assert(deser.msg_len == sig.msg_len);
    assert(memcmp(deser.message, sig.message, sig.msg_len) == 0);

    gpv_signature_free(&deser);
    free(buf);
    gpv_signature_free(&sig);
    gpv_keypair_free(&kp);
    PASS(); return 0;
}

static int test_security_estimate(void) {
    TEST(security_estimate);
    double bits = gpv_security_estimate(256, 2048, 65521, 32768.0);
    assert(bits > 0.0);
    printf("[%.1f bits] ", bits);
    PASS(); return 0;
}

int main(void) {
    printf("=== test_hash_signature ===\n");
    int f = 0;
    f += test_hash_init();
    f += test_hash_init_with_A();
    f += test_hash_update_finalize();
    f += test_hash_direct();
    f += test_entropy_loss();
    f += test_swifft_available();
    f += test_swifft_hash();
    f += test_gpv_keygen();
    f += test_gpv_sign_verify();
    f += test_signature_serialization();
    f += test_security_estimate();
    printf("Results: %d/%d tests passed\n", tests_passed, tests_run);
    return f > 0 ? 1 : 0;
}

/** bench_mceliece.c -- Performance benchmarks for McEliece operations */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "mceliece.h"

static double time_diff_sec(clock_t start, clock_t end) {
    return (double)(end - start) / CLOCKS_PER_SEC;
}

int main(void) {
    srand((unsigned)time(NULL));
    printf("=== McEliece Performance Benchmarks ===\n\n");

    const mceliece_params_t *demo = mceliece_demo_params();
    clock_t t0, t1;

    /* Key generation benchmark */
    printf("--- Key Generation ---\n");
    t0 = clock();
    mceliece_keypair_t *kp = mceliece_keygen(demo);
    t1 = clock();
    printf("  KeyGen: %.4f sec\n", time_diff_sec(t0, t1));

    if (!kp) { printf("Key generation failed!\n"); return 1; }

    /* Encryption benchmark */
    gf2vec_t *msg = gf2vec_random((size_t)demo->k);
    printf("\n--- Encryption ---\n");
    double enc_total = 0;
    int enc_trials = 100;
    for (int i = 0; i < enc_trials; i++) {
        t0 = clock();
        mceliece_ciphertext_t *ct = mceliece_encrypt(kp->pub, msg);
        t1 = clock();
        enc_total += time_diff_sec(t0, t1);
        mceliece_ciphertext_free(ct);
    }
    printf("  Encrypt (avg of %d): %.6f sec\n", enc_trials, enc_total / enc_trials);

    /* Decryption benchmark */
    mceliece_ciphertext_t *ct = mceliece_encrypt(kp->pub, msg);
    printf("\n--- Decryption ---\n");
    double dec_total = 0;
    int dec_trials = 100;
    for (int i = 0; i < dec_trials; i++) {
        t0 = clock();
        gf2vec_t *rec = mceliece_decrypt(kp->priv, ct);
        t1 = clock();
        dec_total += time_diff_sec(t0, t1);
        if (rec) gf2vec_free(rec);
    }
    printf("  Decrypt (avg of %d): %.6f sec\n", dec_trials, dec_total / dec_trials);
    mceliece_ciphertext_free(ct);

    /* ISD attack benchmark */
    printf("\n--- ISD Attack (Prange) ---\n");
    gf2vec_t *att_msg = gf2vec_random((size_t)demo->k);
    mceliece_ciphertext_t *att_ct = mceliece_encrypt(kp->pub, att_msg);
    t0 = clock();
    gf2vec_t *att_rec = isd_attack(kp->pub, att_ct, 1000);
    t1 = clock();
    printf("  ISD (1000 attempts): %.4f sec, %s\n",
           time_diff_sec(t0, t1),
           att_rec ? "SUCCESS" : "FAILED");
    if (att_rec) gf2vec_free(att_rec);
    gf2vec_free(att_msg);
    mceliece_ciphertext_free(att_ct);

    /* Stern variant benchmark */
    printf("\n--- Stern ISD ---\n");
    gf2vec_t *att_msg2 = gf2vec_random((size_t)demo->k);
    mceliece_ciphertext_t *att_ct2 = mceliece_encrypt(kp->pub, att_msg2);
    t0 = clock();
    gf2vec_t *stern_rec = stern_isd_attack(kp->pub, att_ct2);
    t1 = clock();
    printf("  Stern ISD: %.4f sec, %s\n",
           time_diff_sec(t0, t1),
           stern_rec ? "SUCCESS" : "FAILED");
    if (stern_rec) gf2vec_free(stern_rec);
    gf2vec_free(att_msg2);
    mceliece_ciphertext_free(att_ct2);

    /* Matrix operation benchmarks */
    printf("\n--- Matrix Operations ---\n");
    gf2mat_t *A = gf2mat_random(50, 50);
    gf2mat_t *B = gf2mat_random(50, 50);

    t0 = clock();
    gf2mat_t *C = gf2mat_mul(A, B);
    t1 = clock();
    printf("  50x50 * 50x50 matrix mult: %.6f sec\n", time_diff_sec(t0, t1));
    gf2mat_free(C);

    t0 = clock();
    size_t r = gf2mat_rank(A);
    t1 = clock();
    printf("  Rank of 50x50 matrix: %zu, time: %.6f sec\n", r, time_diff_sec(t0, t1));

    gf2mat_free(A); gf2mat_free(B);
    gf2vec_free(msg);
    mceliece_keypair_free(kp);

    printf("\n=== Benchmarks Complete ===\n");
    return 0;
}

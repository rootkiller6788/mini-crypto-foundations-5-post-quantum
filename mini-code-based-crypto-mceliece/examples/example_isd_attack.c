/** example_isd_attack.c -- Information-Set Decoding Attack Demo
 *
 * Demonstrates the best known classical attack on McEliece:
 * Information-Set Decoding (ISD).
 *
 * ISD attacks exploit the fact that if you can guess k error-free
 * positions, the plaintext is recoverable by linear algebra.
 *
 * This demo shows:
 *   - The exponential complexity of ISD
 *   - How parameter choices affect security
 *   - Prange vs Stern variant comparison
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "mceliece.h"

int main(void) {
    srand((unsigned)time(NULL));
    printf("========================================\n");
    printf("  ISD Attack on McEliece Demo\n");
    printf("  Information-Set Decoding (Prange, 1962)\n");
    printf("========================================\n\n");

    const mceliece_params_t *params = mceliece_demo_params();
    printf("Target parameters: n=%d, k=%d, t=%d\n",
           params->n, params->k, params->t);

    /* Theoretical success probability per ISD attempt */
    /* P_success = C(n-t, k) / C(n, k) */
    printf("Theoretical ISD success probability: ~C(n-t,k)/C(n,k)\n");
    printf("Expected attempts: ~C(n,k)/C(n-t,k)\n\n");

    /* Generate a keypair */
    mceliece_keypair_t *kp = mceliece_keygen(params);
    if (!kp) { printf("Key generation failed\n"); return 1; }

    /* Encrypt a known message */
    gf2vec_t *msg = gf2vec_random((size_t)params->k);
    mceliece_ciphertext_t *ct = mceliece_encrypt(kp->pub, msg);

    printf("--- Prange ISD Attack ---\n");
    clock_t start = clock();
    int budget = 5000;
    gf2vec_t *recovered = isd_attack(kp->pub, ct, budget);
    clock_t end = clock();
    double elapsed = (double)(end - start) / CLOCKS_PER_SEC;

    if (recovered) {
        int ok = gf2vec_equal(msg, recovered);
        printf("Prange ISD: %s in %.3f seconds (%d attempts)\n",
               ok ? "SUCCESS" : "FAILURE (wrong plaintext)",
               elapsed, budget);
        gf2vec_free(recovered);
    } else {
        printf("Prange ISD: FAILED within %d attempts (%.3f sec)\n",
               budget, elapsed);
    }

    /* Stern variant */
    printf("\n--- Stern ISD Variant ---\n");
    start = clock();
    gf2vec_t *stern_rec = stern_isd_attack(kp->pub, ct);
    end = clock();
    elapsed = (double)(end - start) / CLOCKS_PER_SEC;

    if (stern_rec) {
        int ok = gf2vec_equal(msg, stern_rec);
        printf("Stern ISD: %s in %.3f seconds\n",
               ok ? "SUCCESS" : "FAILURE (wrong plaintext)", elapsed);
        gf2vec_free(stern_rec);
    } else {
        printf("Stern ISD: FAILED (%.3f sec)\n", elapsed);
    }

    printf("\n--- Security Implications ---\n");
    int sec_level = mceliece_security_level(params);
    printf("Estimated security: ~%d bits\n", sec_level);
    printf("For 256-bit security: use Classic McEliece with n>=6688, t>=128\n");

    gf2vec_free(msg);
    mceliece_ciphertext_free(ct);
    mceliece_keypair_free(kp);

    return 0;
}
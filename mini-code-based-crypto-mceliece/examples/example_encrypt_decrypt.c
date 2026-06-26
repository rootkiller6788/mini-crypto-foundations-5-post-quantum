/** example_encrypt_decrypt.c -- Basic McEliece encryption/decryption demo
 *
 * Demonstrates the complete McEliece workflow:
 *   1. Key generation
 *   2. Message encryption
 *   3. Message decryption
 *   4. Verification
 *
 * Shows all intermediate matrices and code parameters.
 * Uses small demo parameters for readability.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mceliece.h"

int main(void) {
    srand((unsigned)time(NULL));
    printf("========================================\n");
    printf("  McEliece Cryptosystem Demo\n");
    printf("  Code-Based Post-Quantum Cryptography\n");
    printf("========================================\n\n");

    /* Get demo parameters */
    const mceliece_params_t *params = mceliece_demo_params();
    printf("Parameters: GF(2^%d), n=%d, k=%d, t=%d\n",
           params->m, params->n, params->k, params->t);
    printf("Goppa code: [%d, %d, >=%d]\n",
           params->n, params->k, 2*params->t+1);
    printf("Security: ~%d bits (classical)\n\n", mceliece_security_level(params));

    /* Step 1: Key Generation */
    printf("--- Key Generation ---\n");
    mceliece_keypair_t *kp = mceliece_keygen(params);
    if (!kp) { printf("Key generation FAILED!\n"); return 1; }
    printf("Key pair generated successfully.\n");
    printf("  Public key: G_pub is %dx%d matrix (%zu bytes)\n",
           params->k, params->n,
           (size_t)params->k * ((size_t)params->n + 7) / 8);
    printf("  Private key: contains Goppa code trapdoor + scrambler\n\n");

    /* Step 2: Create a message */
    printf("--- Encryption ---\n");
    gf2vec_t *message = gf2vec_alloc((size_t)params->k);
    /* Set a recognizable message pattern */
    for (int i = 0; i < params->k && i < 8; i++)
        gf2vec_set(message, (size_t)i, (i % 3) ? 1 : 0);
    printf("Plaintext (first 8 bits): ");
    for (int i = 0; i < 8 && i < params->k; i++)
        printf("%d", gf2vec_get(message, (size_t)i));
    printf("\n");

    /* Step 3: Encrypt */
    mceliece_ciphertext_t *ct = mceliece_encrypt(kp->pub, message);
    if (!ct) { printf("Encryption FAILED!\n"); return 1; }
    printf("Ciphertext (first 8 bits): ");
    for (int i = 0; i < 8 && i < params->n; i++)
        printf("%d", gf2vec_get(ct->data, (size_t)i));
    printf("\n");
    printf("Error weight added: %d out of %d bits\n\n", params->t, params->n);

    /* Step 4: Decrypt */
    printf("--- Decryption ---\n");
    gf2vec_t *recovered = mceliece_decrypt(kp->priv, ct);
    if (!recovered) { printf("Decryption FAILED!\n"); return 1; }
    printf("Recovered (first 8 bits): ");
    for (int i = 0; i < 8 && i < params->k; i++)
        printf("%d", gf2vec_get(recovered, (size_t)i));
    printf("\n");

    /* Step 5: Verify */
    int ok = gf2vec_equal(message, recovered);
    printf("\n========================================\n");
    printf("  Decryption %s\n", ok ? "SUCCESSFUL!" : "FAILED!");
    printf("  Message recovered correctly: %s\n", ok ? "YES" : "NO");
    printf("========================================\n");

    /* Cleanup */
    gf2vec_free(message);
    gf2vec_free(recovered);
    mceliece_ciphertext_free(ct);
    mceliece_keypair_free(kp);

    return ok ? 0 : 1;
}
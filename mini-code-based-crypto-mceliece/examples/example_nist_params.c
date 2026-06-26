/** example_nist_params.c -- Classic McEliece NIST Parameter Sets
 *
 * Demonstrates the different NIST PQC security levels
 * for the Classic McEliece cryptosystem.
 *
 * Shows:
 *   - NIST Level 1, 3, 5 parameter sets
 *   - Key sizes and ciphertext sizes
 *   - Security estimates
 *   - Post-quantum security context
 *
 * Reference: NIST PQC Standardization, Round 4 (2022)
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>
#include "mceliece.h"

static void print_params(const char *name, const mceliece_params_t *p) {
    printf("  %-20s: m=%2d, n=%5d, k=%4d, t=%3d, security=%d bits\n",
           name, p->m, p->n, p->k, p->t, p->security);
    /* Estimate key sizes */
    size_t pub_bytes = (size_t)p->k * ((size_t)p->n + 7) / 8;
    size_t ct_bytes = (size_t)p->n / 8;
    printf("    Public key:  %zu bytes (%.1f KB)\n",
           pub_bytes, pub_bytes / 1024.0);
    printf("    Ciphertext:  %zu bytes\n", ct_bytes);
    printf("    Message:     %d bits\n", p->k);
}

int main(void) {
    printf("========================================\n");
    printf("  Classic McEliece NIST Parameters\n");
    printf("  Post-Quantum Cryptography Standard\n");
    printf("========================================\n\n");

    printf("Classic McEliece is the only code-based KEM\n");
    printf("advancing to NIST PQC Round 4 (2022).\n\n");

    printf("--- NIST Security Levels ---\n");
    const mceliece_params_t *l1 = mceliece_nist_params(1);
    const mceliece_params_t *l3 = mceliece_nist_params(3);
    const mceliece_params_t *l5 = mceliece_nist_params(5);

    print_params("Level 1 (mceliece348864)", l1);
    print_params("Level 3 (mceliece460896)", l3);
    print_params("Level 5 (mceliece6688128)", l5);

    printf("\n--- Demo Parameters ---\n");
    const mceliece_params_t *demo = mceliece_demo_params();
    print_params("Demo (educational)", demo);

    printf("\n--- Comparison ---\n");
    printf("Parameter         Key Size    CT Size   Security\n");
    printf("------------------------------------------------\n");
    for (int i = 0; i < 4; i++) {
        const mceliece_params_t *p = (i == 0) ? demo :
            (i == 1) ? l1 : (i == 2) ? l3 : l5;
        const char *nm = (i == 0) ? "Demo" :
            (i == 1) ? "348864" : (i == 2) ? "460896" : "6688128";
        size_t pub_bytes = (size_t)p->k * ((size_t)p->n + 7) / 8;
        size_t ct_bytes = (size_t)p->n / 8;
        printf("%-8s         %7zu B   %6zu B   %3d bits\n",
               nm, pub_bytes, ct_bytes, p->security);
    }

    printf("\n--- Post-Quantum Context ---\n");
    printf("RSA-2048 (classical):    ~112 bits security\n");
    printf("RSA-2048 (Shor, quantum): BROKEN\n");
    printf("McEliece (quantum):      SECURE (no known quantum attack)\n");
    printf("\nMain drawback: Large public keys (KB-MB range)\n");
    printf("Main advantage: Small ciphertexts, conservative security\n");

    return 0;
}
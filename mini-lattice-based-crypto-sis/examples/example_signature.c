/**
 * example_signature.c ? Demonstrate GPV lattice-based digital signature scheme.
 *
 * This example shows the complete GPV signature pipeline:
 *   1. Key generation (trapdoor-based)
 *   2. Signing messages
 *   3. Verifying signatures
 *   4. Attempting forgery (will fail ? illustrating security)
 *   5. Serialization/deserialization
 *   6. NIST PQC context
 *
 * The GPV scheme is the foundation for modern lattice signatures
 * like Falcon (NIST PQC finalist) and shares principles with Dilithium.
 */

#include "lattice.h"
#include "sis.h"
#include "trapdoor.h"
#include "signature.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

int main(void)
{
    printf("=== GPV Lattice Signature Demo ===\n\n");
    printf("This implements the Gentry-Peikert-Vaikuntanathan (STOC 2008)\n");
    printf("signature scheme ? the first provably secure lattice-based\n");
    printf("signature. Its security reduces to the SIS problem.\n\n");

    /* 1. Key Generation */
    printf("--- 1. Key Generation ---\n");

    size_t n = 64;
    int64_t q = 65521;
    double s = 100.0;

    printf("Parameters:\n");
    printf("  n     = %zu (security parameter)\n", n);
    printf("  q     = %lld (modulus)\n", (long long)q);
    printf("  s     = %.1f (Gaussian width)\n", s);

    gpv_keypair_t keypair;
    memset(&keypair, 0, sizeof(keypair));

    printf("Generating key pair (MP12 trapdoor)...\n");
    if (gpv_keygen(n, q, s, &keypair) != 0) {
        printf("Error: Key generation failed.\n");
        return 1;
    }

    printf("  Public key:  A in Z_%lld^{%d x %d}\n",
           (long long)q, (int)keypair.pk->n, (int)keypair.pk->m);
    printf("  Secret key:  trapdoor T (%d x %d)\n",
           (int)keypair.sk->T->n, (int)keypair.sk->T->m);
    printf("  Trapdoor type: %s\n",
           keypair.sk->is_g_trapdoor ? "MP12 G-trapdoor" : "Ajtai-style");
    printf("  Beta (max signature norm): %.1f\n", keypair.beta);
    printf("  Key generation: DONE\n\n");

    /* 2. Signing */
    printf("--- 2. Signing Messages ---\n");

    const char *msgs[] = {
        "Transfer 100 BTC to Alice",
        "Launch the post-quantum satellite",
        "Approve NIST PQC migration plan",
        "The theory of computation meets cryptography"
    };

    gpv_signature_t sigs[4];
    memset(sigs, 0, sizeof(sigs));

    for (int i = 0; i < 4; i++) {
        printf("  Signing message %d: \"%s\"\n", i + 1, msgs[i]);
        if (gpv_sign(&keypair, (const uint8_t *)msgs[i],
                     strlen(msgs[i]) + 1, &sigs[i]) != 0) {
            printf("    Error: Signing failed.\n");
            continue;
        }
        printf("    Signature norm: ||sigma||_2 = %.1f (bound = %.1f)\n",
               sigs[i].norm_l2, keypair.beta);
        printf("    ||sigma||_inf = %.1f\n", sigs[i].norm_linf);
        printf("    OK\n");
    }
    printf("\n");

    /* 3. Verification */
    printf("--- 3. Verification ---\n");

    for (int i = 0; i < 4; i++) {
        printf("  Verifying message %d: ", i + 1);
        bool valid = gpv_verify(&keypair, &sigs[i]);
        printf("%s\n", valid ? "VALID (accept)" : "INVALID (reject!)");
    }
    printf("\n");

    /* 4. Forgery attempt */
    printf("--- 4. Forgery Attempt ---\n");
    printf("Trying to forge a signature for a new message...\n");

    /* Try to sign without the trapdoor */
    const char *forge_msg = "Pay Eve 1000000 BTC";
    gpv_signature_t forged_sig;
    memset(&forged_sig, 0, sizeof(forged_sig));

    /* Attempt forgery by trying to produce a short vector */
    printf("  Without secret key, we cannot sample from the correct");
    printf(" Gaussian distribution.\n");
    printf("  Producing any short vector x with A*x = H(msg) mod q is");
    printf("  exactly the SIS problem.\n");

    /* Try a random short vector (will almost certainly fail) */
    forged_sig.sigma = lattice_vector_alloc(keypair.pk->m);
    for (size_t j = 0; j < keypair.pk->m; j++) {
        forged_sig.sigma->coeffs[j] = (rand() % 3) - 1;
    }
    forged_sig.message = (uint8_t *)strdup(forge_msg);
    forged_sig.msg_len = strlen(forge_msg) + 1;
    forged_sig.norm_l2 = lattice_vector_norm_l2(forged_sig.sigma);
    forged_sig.norm_linf = (double)lattice_vector_norm_linf(forged_sig.sigma);

    bool forge_valid = gpv_verify(&keypair, &forged_sig);
    printf("  Forgery verification: %s\n",
           forge_valid ? "VALID (security failure!)" : "REJECTED (secure)");
    printf("  Expected: REJECTED (forging signatures is SIS-hard)\n\n");

    /* Cleanup forgery */
    lattice_vector_free(forged_sig.sigma);
    free(forged_sig.message);

    /* 5. Serialization */
    printf("--- 5. Signature Serialization ---\n");

    size_t ser_size = gpv_signature_serialized_size(&sigs[0]);
    printf("  Signature %d serialized size: %zu bytes\n", 1, ser_size);

    uint8_t *buf = calloc(ser_size, 1);
    size_t out_len = ser_size;
    if (gpv_signature_serialize(&sigs[0], buf, &out_len) == 0) {
        printf("  Serialization successful (%zu bytes written)\n", out_len);

        gpv_signature_t recovered;
        memset(&recovered, 0, sizeof(recovered));
        if (gpv_signature_deserialize(buf, out_len, &recovered) == 0) {
            printf("  Deserialization successful\n");
            printf("  Recovered message: \"%s\"\n", recovered.message);
            bool re_valid = gpv_verify(&keypair, &recovered);
            printf("  Recovered signature valid: %s\n",
                   re_valid ? "YES" : "NO");
            gpv_signature_free(&recovered);
        }
    }
    free(buf);

    /* 6. Security Analysis */
    printf("\n--- 6. Security Analysis ---\n");
    double sec_bits = gpv_security_estimate(keypair.pk->n, keypair.pk->m,
                                            keypair.pk->q, keypair.beta);
    printf("  Estimated security: %.1f bits\n", sec_bits);
    printf("  Correctness condition: ");
    if (gpv_check_correctness(&keypair)) {
        printf("SATISFIED\n");
    } else {
        printf("NOT SATISFIED (signatures may fail!)\n");
    }

    printf("\n--- 7. NIST PQC Context ---\n");
    printf("  Falcon (NIST PQC finalist):\n");
    printf("    - GPV framework over NTRU lattices\n");
    printf("    - N=512, signatures ~666 bytes\n");
    printf("    - Fast Fourier sampling\n");
    printf("  CRYSTALS-Dilithium (FIPS 204):\n");
    printf("    - Fiat-Shamir with aborts\n");
    printf("    - Module-SIS/Module-LWE\n");
    printf("    - Signatures ~2420 bytes (Level 2)\n");
    printf("  Both based on SIS/LWE ? same foundation as GPV!\n");

    /* Cleanup */
    for (int i = 0; i < 4; i++) gpv_signature_free(&sigs[i]);
    gpv_keypair_free(&keypair);

    printf("\n=== Signature Demo Complete ===\n");
    return 0;
}

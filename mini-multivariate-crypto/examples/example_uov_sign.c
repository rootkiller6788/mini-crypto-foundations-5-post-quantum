/*
 * example_uov_sign.c — UOV Signature Example
 *
 * Demonstrates UOV key generation, signing, and verification.
 * Uses small parameters for quick execution.
 *
 * L6: Canonical problem — UOV signature forgery
 * L7: Application — NIST PQC Round 4 (MAYO is UOV-based)
 *
 * Reference: Kipnis-Patarin-Goubin (Eurocrypt 1999)
 */

#include "oil_vinegar.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("╔══════════════════════════════════════════╗\n");
    printf("║  UOV Signature Demo                      ║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    /* Set up UOV parameters (toy example for demonstration) */
    uov_params_t params;
    params.o = 4;   /* oil variables */
    params.v = 8;   /* vinegar variables */
    params.m = 4;   /* equations */
    size_t n = uov_n(params);  /* total variables = 12 */

    printf("Parameters: o=%zu, v=%zu, n=%zu, m=%zu\n",
           params.o, params.v, n, params.m);

    /* Generate key pair */
    printf("Generating key pair... ");
    uov_keypair_t* kp = uov_keygen(&params);
    if (!kp) { printf("FAILED\n"); return 1; }
    printf("OK\n");

    /* Key sizes */
    printf("Public key size:  %zu bytes\n", uov_public_key_size(&params));
    printf("Private key size: %zu bytes\n", uov_private_key_size(&params));
    printf("Signature size:   %zu bytes\n", uov_signature_size(&params));

    /* Create a message to sign */
    const char* msg = "Hello, Multivariate Crypto!";
    printf("\nMessage: \"%s\"\n", msg);

    /* Hash message (simple: just first m bytes) */
    gf256 message_hash[4];
    for (size_t i = 0; i < 4 && i < strlen(msg); i++) {
        message_hash[i] = (gf256)msg[i];
    }
    printf("Message hash: [%02x %02x %02x %02x]\n",
           message_hash[0], message_hash[1],
           message_hash[2], message_hash[3]);

    /* Sign */
    printf("Signing... ");
    gf256* signature = uov_sign(kp, message_hash, 50);
    if (!signature) {
        printf("FAILED (singular system after max retries)\n");
        uov_keypair_free(kp);
        return 1;
    }
    printf("OK\n");
    printf("Signature: [");
    for (size_t i = 0; i < n && i < 8; i++) {
        printf("%02x ", signature[i]);
    }
    printf("...]\n");

    /* Verify */
    printf("Verifying... ");
    int valid = uov_verify(kp, message_hash, signature);
    printf("%s\n", valid ? "VALID" : "INVALID");

    /* Tamper test */
    signature[0] ^= 0x01;
    printf("Tampered signature verify... ");
    valid = uov_verify(kp, message_hash, signature);
    printf("%s\n", valid ? "VALID (unexpected!)" : "INVALID (correct)");

    /* NIST parameter recommendations */
    printf("\nNIST PQC parameter recommendations:\n");
    for (int level = 128; level <= 256; level += 64) {
        uov_params_t rec;
        uov_nist_params(level, &rec);
        printf("  Security %d-bit: o=%zu, v=%zu\n", level, rec.o, rec.v);
    }

    free(signature);
    uov_keypair_free(kp);

    printf("\n✅ UOV signature demo complete.\n");
    return 0;
}

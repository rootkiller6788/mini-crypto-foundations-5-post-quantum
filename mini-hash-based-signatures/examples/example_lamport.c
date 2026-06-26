/*
 * example_lamport.c - Lamport OTS End-to-End Example
 *
 * L6 Canonical Problem: Demonstrate one-time signature usage
 * with Lamport's scheme. Sign a message, verify it, and show
 * that tampering is detected.
 *
 * Knowledge points demonstrated:
 *   - Key generation: 512 x 32-byte secrets
 *   - Hash-then-sign paradigm
 *   - Signature verification
 *   - Tamper detection
 *   - One-time constraint: second signing breaks security
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551
 */

#include "../include/lamport_ots.h"
#include "../include/hbs_common.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    lamport_sk_t sk;
    lamport_pk_t pk;
    lamport_sig_t sig;

    printf("=== Lamport One-Time Signature Example ===\n\n");

    /* Step 1: Generate key pair */
    printf("[1] Generating Lamport key pair...\n");
    lamport_keygen(&sk, &pk);
    printf("    Secret key:   %d x 32 bytes = %llu bytes\n",
           LAMPORT_N_SECRETS,
           (unsigned long long)(LAMPORT_N_SECRETS * HBS_N));
    printf("    Public key:   %d x 32 bytes = %llu bytes\n",
           LAMPORT_N_SECRETS,
           (unsigned long long)(LAMPORT_N_SECRETS * HBS_N));

    /* Step 2: Sign a message */
    const char *message = "Alice pays Bob 100 BTC";
    printf("\n[2] Signing message: \"%s\"\n", message);
    lamport_sign_message(&sig, &sk,
                         (const uint8_t *)message, strlen(message));
    printf("    Signature:    %d x 32 bytes = %llu bytes\n",
           LAMPORT_N_SIG,
           (unsigned long long)(LAMPORT_N_SIG * HBS_N));

    /* Step 3: Verify the valid signature */
    printf("\n[3] Verifying valid signature...\n");
    int ok = lamport_verify_message(&sig, &pk,
                                    (const uint8_t *)message, strlen(message));
    printf("    Result: %s\n", ok ? "VALID (signature accepted)" : "INVALID");

    /* Step 4: Try to verify with tampered message */
    const char *tampered = "Alice pays Eve  100 BTC";
    printf("\n[4] Verifying tampered message: \"%s\"\n", tampered);
    ok = lamport_verify_message(&sig, &pk,
                                (const uint8_t *)tampered, strlen(tampered));
    printf("    Result: %s\n", ok ? "VALID (forgery!)" : "INVALID (tamper detected)");

    /* Step 5: Demonstrate one-time security property */
    printf("\n[5] One-time security demonstration:\n");
    printf("    If we sign a second message with the same key,\n");
    printf("    an attacker who sees both signatures can forge\n");
    printf("    a signature on ANY third message by mixing\n");
    printf("    the revealed preimages.\n");
    printf("    Theorem (Lamport 1979): The scheme is secure\n");
    printf("    for exactly ONE signature per key pair.\n");

    /* Step 6: Show abstract size comparison */
    printf("\n[6] Size analysis:\n");
    printf("    Public key:  16 KB (Lamport)\n");
    printf("    Signature:    8 KB (Lamport)\n");
    printf("    Post-quantum: 128-bit security (Grover-optimized)\n");

    printf("\n=== Example complete ===\n");
    return 0;
}
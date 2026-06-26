/**
 * @file sike_demo.c
 * @brief End-to-end SIKE KEM demonstration
 *
 * Demonstrates a complete SIKE key encapsulation cycle:
 *  1. Initialize SIKE with toy parameters (p=431)
 *  2. Generate Alice's keypair
 *  3. Bob encapsulates a shared secret using Alice's public key
 *  4. Alice decapsulates the ciphertext to recover the shared secret
 *  5. Verify that both parties share the same secret
 *
 * This is the "happy path" for post-quantum key exchange.
 *
 * Build: make examples
 * Run:   ./build/sike_demo
 */

#include "../include/sike.h"
#include "../include/symmetric_primitives.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("╔══════════════════════════════════════════╗\n");
    printf("║   SIKE KEM Demonstration                ║\n");
    printf("║   Supersingular Isogeny Key Encapsulation║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    /* Step 1: Initialize SIKE context */
    printf("[1] Initializing SIKE with toy parameters (p=431)...\n");
    sike_ctx_t ctx;
    if (!sike_init(&ctx, SIKE_TOY)) {
        printf("ERROR: Failed to initialize SIKE context\n");
        return 1;
    }
    printf("    Prime: p = %llu = 2^%zu * 3^%zu - 1\n",
           (unsigned long long)ctx.params.p,
           ctx.params.eA, ctx.params.eB);
    printf("    Starting curve: y^2 = x^3 + x (A=0)\n");
    printf("    Alice's isogeny degree: 2^%zu = %llu\n",
           ctx.params.eA, (unsigned long long)ctx.params.two_pow_eA);
    printf("    Bob's isogeny degree:   3^%zu = %llu\n",
           ctx.params.eB, (unsigned long long)ctx.params.three_pow_eB);
    printf("    OK\n\n");

    /* Step 2: Alice generates her keypair */
    printf("[2] Alice generates keypair...\n");
    sike_pubkey_t alice_pk;
    sike_privkey_t alice_sk;
    if (!sike_keygen(&alice_pk, &alice_sk, &ctx)) {
        printf("ERROR: Key generation failed\n");
        sike_free(&ctx);
        return 1;
    }
    printf("    Private key: %zu bytes generated\n", alice_sk.len);
    printf("    Public key:  %zu bytes generated\n", alice_pk.len);
    printf("    OK\n\n");

    /* Step 3: Bob encapsulates a shared secret */
    printf("[3] Bob encapsulates shared secret...\n");
    sike_ss_t ss_bob;
    sike_ciphertext_t ct;
    if (!sike_encaps(&ss_bob, &ct, &alice_pk, &ctx)) {
        printf("ERROR: Encapsulation failed\n");
        sike_free(&ctx);
        return 1;
    }
    printf("    Ciphertext: %zu bytes\n", ct.len);
    printf("    Shared secret (Bob):  ");
    for (int i = 0; i < 8; i++) printf("%02x", ss_bob.data[i]);
    printf("...\n");
    printf("    OK\n\n");

    /* Step 4: Alice decapsulates the shared secret */
    printf("[4] Alice decapsulates shared secret...\n");
    sike_ss_t ss_alice;
    if (!sike_decaps(&ss_alice, &ct, &alice_sk, &ctx)) {
        printf("ERROR: Decapsulation failed\n");
        sike_free(&ctx);
        return 1;
    }
    printf("    Shared secret (Alice):");
    for (int i = 0; i < 8; i++) printf("%02x", ss_alice.data[i]);
    printf("...\n");
    printf("    OK\n\n");

    /* Step 5: Verify shared secrets match */
    printf("[5] Verifying shared secrets...\n");
    int match = sike_constant_time_compare(ss_bob.data, ss_alice.data,
                                            SIKE_SHARED_SECRET_BYTES);
    if (match) {
        printf("    ✅ SUCCESS: Bob and Alice share the same secret!\n");
        printf("    The SIDH commutativity holds: j(E_AB) = j(E_BA)\n\n");
    } else {
        printf("    ❌ FAILURE: Shared secrets do not match!\n");
        sike_free(&ctx);
        return 1;
    }

    /* Summary */
    printf("╔══════════════════════════════════════════╗\n");
    printf("║   SIKE KEM Demo Complete ✅             ║\n");
    printf("║   Post-quantum key exchange works!      ║\n");
    printf("╚══════════════════════════════════════════╝\n");

    sike_free(&ctx);
    return 0;
}

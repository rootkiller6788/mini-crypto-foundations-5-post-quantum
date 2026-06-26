/*
 * example_mss.c - Merkle Signature Scheme End-to-End Example
 *
 * L6 Canonical Problem: Demonstrate many-time signature using MSS.
 * Show how a Merkle tree converts a one-time scheme (Lamport) into
 * a many-time scheme with logarithmic verification.
 *
 * Knowledge points demonstrated:
 *   - OTS-to-many-time conversion via Merkle tree
 *   - Authentication path: O(log N) verification
 *   - State management: sequential leaf usage
 *   - Forward security: independent leaves
 *   - Key exhaustion detection
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551
 */

#include "../include/mss.h"
#include "../include/hbs_common.h"
#include "../include/lamport_ots.h"
#include "../include/merkle_tree.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    mss_keypair_t kp;
    mss_signature_t sig;
    int ret;

    printf("=== Merkle Signature Scheme (MSS) Example ===\n\n");

    /* Build tree with h=4 (16 OTS key pairs) */
    int tree_height = 4;
    printf("[1] Generating MSS key pair (tree height %d, %d leaves)...\n",
           tree_height, 1 << tree_height);
    ret = mss_keygen(&kp, tree_height);
    if (ret != 0) {
        printf("    ERROR: key generation failed\n");
        return 1;
    }
    printf("    Public key:  32 bytes (Merkle root)\n");
    printf("    Secret key:  %d Lamport key pairs\n", 1 << tree_height);

    /* Sign a few messages to demonstrate many-time usage */
    const char *messages[] = {
        "Transaction #1: Alice -> Bob, 50 BTC",
        "Transaction #2: Bob -> Charlie, 30 BTC",
        "Transaction #3: Charlie -> Alice, 10 BTC"
    };
    int num_msgs = 3;

    printf("\n[2] Signing %d messages...\n", num_msgs);
    for (int i = 0; i < num_msgs; i++) {
        ret = mss_sign(&sig, &kp,
                       (const uint8_t *)messages[i], strlen(messages[i]));
        if (ret != 0) {
            printf("    ERROR: signing failed at message %d\n", i);
            return 1;
        }
        printf("    Signed [%d]: \"%s\"\n", sig.leaf_index, messages[i]);

        /* Verify immediately */
        int ok = mss_verify(&sig, kp.root,
                            (const uint8_t *)messages[i], strlen(messages[i]));
        printf("    Verify: %s\n", ok ? "VALID" : "INVALID");

        /* Verify auth path length (logarithmic property) */
        printf("    Auth path: %d hashes (O(log N) verification)\n",
               sig.auth_path.height);
    }

    /* Show remaining signatures */
    printf("\n[3] Signatures remaining: %d / %d\n",
           mss_remaining(&kp), 1 << tree_height);

    /* Demonstrate logarithmic verification */
    printf("\n[4] Logarithmic verification property:\n");
    printf("    Tree with %d leaves requires only %d hash\n",
           1 << tree_height, tree_height);
    printf("    computations to verify a signature.\n");
    printf("    A tree with 1 million leaves requires only\n");
    printf("    20 hash computations - O(log N) efficiency.\n");

    /* Demonstrate tamper detection */
    printf("\n[5] Tamper detection:\n");
    /* Create a signature on a message, then try to verify with wrong msg */
    ret = mss_sign(&sig, &kp,
                   (const uint8_t *)"secret message", 14);
    int ok = mss_verify(&sig, kp.root, (const uint8_t *)"fake message", 12);
    printf("    Tampered message verified: %s\n", ok ? "FORGERY SUCCEEDED" : "REJECTED");

    /* Cleanup */
    mss_free(&kp);
    printf("\n=== Example complete ===\n");
    return 0;
}
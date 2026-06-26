/*
 * example_xmss.c - XMSS End-to-End Example
 *
 * L6 Canonical Problem: Demonstrate stateful hash-based signing
 * with XMSS. Show WOTS+ in action, Merkle auth paths, forward
 * security, and state management.
 *
 * L7 Application: XMSS is used in production for firmware signing
 * and software update authentication (RFC 8391, NIST SP 800-208).
 *
 * Knowledge points demonstrated:
 *   - PRF-based key derivation from master seed
 *   - WOTS+ chains with XOR randomization
 *   - Forward security via incremental index
 *   - Logarithmic auth path verification
 *   - Stateful operation requirement
 *
 * Courses: MIT 6.875, Princeton COS 551, ETH 263-4660
 */

#include "../include/xmss.h"
#include "../include/hbs_common.h"
#include "../include/winternitz_ots.h"
#include "../include/merkle_tree.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    xmss_pk_t pk;
    xmss_sk_t sk;
    xmss_signature_t sig;
    int ret;

    printf("=== XMSS (eXtended Merkle Signature Scheme) Example ===\n\n");

    /* Use small tree for quick demonstration */
    int h = 4;  /* 16 signatures */
    printf("[1] Generating XMSS key pair (height=%d, %d signatures)...\n",
           h, 1 << h);
    ret = xmss_keygen(&pk, &sk, h);
    if (ret != 0) {
        printf("    ERROR: keygen failed\n");
        return 1;
    }
    printf("    Public key:  64 bytes (root + pub_seed)\n");
    printf("    Secret key:  64 bytes (master seed + index)\n");
    printf("    Key material: ALL WOTS+ keys derived from 32-byte seed!\n");

    /* Demonstrate WOTS+ parameters */
    printf("\n[2] WOTS+ parameters:\n");
    printf("    n (security):  256 bits\n");
    printf("    w (Winternitz): %d\n", WOTS_PLUS_W);
    printf("    L (chains):    %d (%d message + %d checksum)\n",
           WOTS_PLUS_L, WOTS_PLUS_L1, WOTS_PLUS_L2);
    printf("    Max chain len: %d\n", WOTS_PLUS_WM1);
    printf("    Signature size: %d bytes\n",
           WOTS_PLUS_L * HBS_N);

    /* Sign messages */
    const char *msgs[] = {
        "Firmware v2.1.0 - Security patch #1",
        "Firmware v2.1.1 - Security patch #2",
        "Firmware v2.2.0 - Feature update"
    };
    int n_msgs = 3;

    printf("\n[3] Signing %d messages (stateful, sequential):\n", n_msgs);
    for (int i = 0; i < n_msgs; i++) {
        printf("\n    --- Message %d (leaf index %u) ---\n", i + 1, sk.index);
        printf("    Message: \"%s\"\n", msgs[i]);

        ret = xmss_sign(&sig, &sk, &pk,
                        (const uint8_t *)msgs[i], strlen(msgs[i]));
        if (ret != 0) {
            printf("    ERROR: signing failed\n");
            return 1;
        }

        /* Verify */
        int ok = xmss_verify(&sig, &pk,
                             (const uint8_t *)msgs[i], strlen(msgs[i]));
        printf("    Verify: %s\n", ok ? "VALID" : "INVALID");
        printf("    Auth path: %d hashes\n", sig.auth_path.height);
    }

    /* State management */
    printf("\n[4] State management:\n");
    printf("    Current index:    %u\n", sk.index);
    printf("    Remaining sigs:   %d\n", xmss_remaining(&sk, h));
    printf("    WARNING: Skipping indices compromises security.\n");
    printf("    Each leaf used exactly once (forward security).\n");

    /* Forward security demonstration */
    printf("\n[5] Forward security property:\n");
    printf("    Compromising current WOTS+ key does NOT\n");
    printf("    compromise signatures from previous leaves.\n");
    printf("    Each leaf has independent OTS keys derived\n");
    printf("    from PRF(seed, address) -- no shared secrets.\n");

    /* Comparison with Lamport */
    printf("\n[6] WOTS+ vs Lamport comparison:\n");
    printf("    Lamport sig:   8,192 bytes (256 x 32)\n");
    printf("    WOTS+ sig:     2,144 bytes (67 x 32)\n");
    printf("    Improvement:   3.8x smaller\n");
    printf("    Cost:          w-1 = 15 hash iterations per chain\n");

    printf("\n=== Example complete ===\n");
    return 0;
}
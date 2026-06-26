/**
 * example_hash.c ? Demonstrate SIS-based cryptographic hashing.
 *
 * Shows:
 *   1. Initializing a SIS hash function
 *   2. Hashing messages of varying lengths
 *   3. Verifying collision resistance properties
 *   4. SWIFFT FFT-based hashing (when parameters permit)
 *   5. Entropy loss analysis
 */

#include "lattice.h"
#include "sis.h"
#include "hash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

int main(void)
{
    printf("=== SIS-based Hash Function Demo ===\n\n");

    /* 1. Initialize hash with small parameters (demo only) */
    size_t n = 4;
    size_t m = 16;
    int64_t q = 17;

    printf("Hash parameters: n=%zu, m=%zu, q=%lld\n", n, m, (long long)q);
    printf("Compression: %zu bits -> %.1f bits\n",
           m, (double)n * log2((double)q));
    printf("Entropy loss: %.1f bits\n\n", sis_hash_entropy_loss(m, n, q));

    /* 2. Hash some messages */
    sis_hash_ctx_t ctx;
    sis_hash_init(&ctx, n, m, q);

    const char *messages[] = {
        "Hello, post-quantum world!",
        "Lattice-based cryptography",
        "Short Integer Solution (SIS)",
        "The quick brown fox jumps over the lazy dog"
    };

    printf("Hashing messages...\n");
    for (int i = 0; i < 4; i++) {
        sis_hash_ctx_t msg_ctx;
        sis_hash_init(&msg_ctx, n, m, q);

        sis_hash_update(&msg_ctx, (const uint8_t *)messages[i],
                        strlen(messages[i]) + 1);

        sis_hash_digest_t digest;
        memset(&digest, 0, sizeof(digest));
        sis_hash_finalize(&msg_ctx, &digest);

        char hex[128];
        sis_hash_digest_to_hex(&digest, hex);
        printf("  Message %d: \"%s\"\n", i + 1, messages[i]);
        printf("    Digest: %s\n\n", hex);

        sis_hash_digest_free(&digest);
        sis_hash_ctx_free(&msg_ctx);
    }

    /* 3. Demonstrate determinism: same message => same hash */
    printf("Determinism check: hashing \"test\" twice...\n");
    sis_hash_digest_t d1, d2;
    memset(&d1, 0, sizeof(d1));
    memset(&d2, 0, sizeof(d2));

    sis_hash_direct(n, m, q, (const uint8_t *)"test", 5, &d1);
    sis_hash_direct(n, m, q, (const uint8_t *)"test", 5, &d2);

    int cmp = sis_hash_digest_cmp(&d1, &d2);
    printf("  Same message hash comparison: %s\n\n", cmp == 0 ? "EQUAL (good)" : "DIFFERENT (bug!)");

    /* 4. Test collision resistance property */
    printf("Collision resistance analysis:\n");
    printf("  For n=%zu, q=%lld: output space = %lld^n = %.0f\n",
           n, (long long)q, (long long)q, pow((double)q, (double)n));
    printf("  Input space (binary) = 2^m = %.0f\n", pow(2.0, (double)m));
    printf("  By pigeonhole, collisions MUST exist when m > n*log2(q)\n");
    printf("  m=%zu, n*log2(q) = %.1f => collision region: %s\n",
           m, (double)n * log2((double)q),
           (double)m > (double)n * log2((double)q) ? "YES" : "NO");
    printf("  (But finding them is SIS-hard for secure parameters!)\n\n");

    /* 5. SWIFFT demo (if parameters allow) */
    printf("SWIFFT compatibility check:\n");
    printf("  SWIFFT requires: n power of 2, q == 1 mod 2n\n");

    size_t swifft_n = 8;
    int64_t swifft_q = 17; /* 17 mod 16 = 1, OK */
    if (sis_hash_swifft_available(swifft_n, swifft_q)) {
        printf("  n=%zu, q=%lld: SWIFFT AVAILABLE\n", swifft_n, (long long)swifft_q);
        uint8_t swifft_data[] = "SWIFFT example message for lattice-based hashing";
        sis_hash_digest_t sd;
        memset(&sd, 0, sizeof(sd));
        sis_hash_swifft(swifft_n, 2, swifft_q, swifft_data,
                        sizeof(swifft_data), &sd);
        char shex[256];
        sis_hash_digest_to_hex(&sd, shex);
        printf("  SWIFFT hash: %s\n", shex);
        sis_hash_digest_free(&sd);
    }

    sis_hash_digest_free(&d1);
    sis_hash_digest_free(&d2);
    sis_hash_ctx_free(&ctx);

    printf("\n=== Hash Demo Complete ===\n");
    return 0;
}

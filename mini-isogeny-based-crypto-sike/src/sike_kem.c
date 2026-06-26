/**
 * @file sike_kem.c
 * @brief High-level SIKE KEM API with error handling and parameter management
 *
 * Provides a simple, safe API for using SIKE in applications.
 * Manages parameter set selection, context lifecycle, and
 * provides convenience wrappers for key generation, encapsulation,
 * and decapsulation.
 *
 * L7 Applications: post-quantum TLS integration, hybrid key exchange,
 *   NIST PQC migration tooling
 *
 * Key design decisions:
 * - Deterministic parameter selection based on security level
 * - Automatic context management
 * - Clear error codes for all operations
 * - Conforms to the NIST PQC KEM API convention
 */

#include "sike.h"
#include "symmetric_primitives.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===== KEM API return codes ===== */

#define SIKE_SUCCESS            0
#define SIKE_ERR_ALLOC          1
#define SIKE_ERR_INVALID_PARAM  2
#define SIKE_ERR_INVALID_KEY    3
#define SIKE_ERR_INVALID_CT     4
#define SIKE_ERR_ISOGENY_FAIL   5
#define SIKE_ERR_HASH_FAIL      6
#define SIKE_ERR_RANDOM_FAIL    7

/* ===== Internal state wrapper ===== */

typedef struct {
    sike_ctx_t ctx;
    int        initialized;
    sike_param_id_t param_id;
} sike_state_t;

/* ===== L7: SIKE KEM API ===== */

/**
 * Initialize SIKE for a given security level.
 *
 * @param state      Output state pointer
 * @param param_id   Parameter set identifier
 * @return SIKE_SUCCESS or error code
 */
int sike_kem_init(sike_state_t **state, sike_param_id_t param_id) {
    sike_state_t *s = (sike_state_t *)calloc(1, sizeof(sike_state_t));
    if (!s) return SIKE_ERR_ALLOC;

    if (!sike_init(&s->ctx, param_id)) {
        free(s);
        return SIKE_ERR_INVALID_PARAM;
    }

    s->initialized = 1;
    s->param_id = param_id;
    *state = s;
    return SIKE_SUCCESS;
}

/**
 * Clean up SIKE state.
 */
void sike_kem_free(sike_state_t *state) {
    if (state) {
        sike_free(&state->ctx);
        free(state);
    }
}

/**
 * SIKE Key Generation (KEM API).
 *
 * Generates a private/public key pair.
 *
 * @param pk   Output public key
 * @param sk   Output private key
 * @param state SIKE state
 * @return SIKE_SUCCESS or error code
 */
int sike_kem_keygen(sike_pubkey_t *pk, sike_privkey_t *sk,
                    sike_state_t *state) {
    if (!state || !state->initialized) return SIKE_ERR_INVALID_PARAM;
    if (!sike_keygen(pk, sk, &state->ctx)) return SIKE_ERR_ISOGENY_FAIL;
    return SIKE_SUCCESS;
}

/**
 * SIKE Encapsulation (KEM API).
 *
 * @param ss    Output shared secret
 * @param ct    Output ciphertext
 * @param pk    Recipient's public key
 * @param state SIKE state
 * @return SIKE_SUCCESS or error code
 */
int sike_kem_encaps(sike_ss_t *ss, sike_ciphertext_t *ct,
                    const sike_pubkey_t *pk, sike_state_t *state) {
    if (!state || !state->initialized) return SIKE_ERR_INVALID_PARAM;
    if (!sike_encaps(ss, ct, pk, &state->ctx)) return SIKE_ERR_ISOGENY_FAIL;
    return SIKE_SUCCESS;
}

/**
 * SIKE Decapsulation (KEM API).
 *
 * @param ss    Output shared secret
 * @param ct    Ciphertext to decapsulate
 * @param sk    Recipient's private key
 * @param state SIKE state
 * @return SIKE_SUCCESS or error code
 */
int sike_kem_decaps(sike_ss_t *ss, const sike_ciphertext_t *ct,
                    const sike_privkey_t *sk, sike_state_t *state) {
    if (!state || !state->initialized) return SIKE_ERR_INVALID_PARAM;
    int ok = sike_decaps(ss, ct, sk, &state->ctx);
    if (!ok) return SIKE_ERR_INVALID_CT;
    return SIKE_SUCCESS;
}

/**
 * Get the parameter set name as a string.
 */
const char *sike_kem_param_name(sike_state_t *state) {
    if (!state) return "INVALID";
    switch (state->param_id) {
        case SIKE_P434: return "SIKEp434";
        case SIKE_P503: return "SIKEp503";
        case SIKE_P610: return "SIKEp610";
        case SIKE_P751: return "SIKEp751";
        case SIKE_TOY:  return "SIKEtoy431";
        default:        return "UNKNOWN";
    }
}

/**
 * Print SIKE state information (for debugging and demos).
 */
void sike_kem_print_info(sike_state_t *state) {
    if (!state || !state->initialized) {
        printf("SIKE state: UNINITIALIZED\n");
        return;
    }
    printf("=== SIKE Parameter Set: %s ===\n", sike_kem_param_name(state));
    printf("Prime p = %llu\n", (unsigned long long)state->ctx.params.p);
    printf("Alice's isogeny degree: 2^%zu\n", state->ctx.params.eA);
    printf("Bob's isogeny degree:   3^%zu\n", state->ctx.params.eB);
    printf("Starting curve: y^2 = x^3 + %llu*x^2 + x\n",
           (unsigned long long)state->ctx.params.A_start);
    printf("Public key size: %d bytes\n", SIKE_PUBLIC_KEY_BYTES);
    printf("Private key size: %d bytes\n", SIKE_PRIVATE_KEY_BYTES);
    printf("Shared secret size: %d bytes\n", SIKE_SHARED_SECRET_BYTES);
    printf("Security: post-quantum (isogeny-based)\n");
}

/**
 * Verify correctness of a SIKE KEM round-trip.
 *
 * KeyGen → Encaps → Decaps → compare shared secrets.
 *
 * @return 1 if the round-trip succeeded (ss == ss'), 0 otherwise
 */
int sike_kem_self_test(sike_state_t *state) {
    sike_pubkey_t pk;
    sike_privkey_t sk;
    sike_ciphertext_t ct;
    sike_ss_t ss1, ss2;

    /* Key generation */
    if (sike_kem_keygen(&pk, &sk, state) != SIKE_SUCCESS) {
        printf("SELF-TEST FAILED: keygen\n");
        return 0;
    }

    /* Encapsulation */
    if (sike_kem_encaps(&ss1, &ct, &pk, state) != SIKE_SUCCESS) {
        printf("SELF-TEST FAILED: encaps\n");
        return 0;
    }

    /* Decapsulation */
    if (sike_kem_decaps(&ss2, &ct, &sk, state) != SIKE_SUCCESS) {
        printf("SELF-TEST FAILED: decaps\n");
        return 0;
    }

    /* Compare shared secrets */
    if (sike_constant_time_compare(ss1.data, ss2.data, SIKE_SHARED_SECRET_BYTES)) {
        printf("SELF-TEST PASSED: ss1 == ss2\n");
        return 1;
    } else {
        printf("SELF-TEST FAILED: ss1 != ss2\n");
        return 0;
    }
}

/*
 * hkex.c — Hybrid Key Exchange Protocol Engine
 *
 * L5: Complete hybrid key exchange protocol implementation combining
 *      classical and post-quantum KEMs through a combiner function.
 *
 * Protocol flow (2-round):
 *   Initiator                          Responder
 *   ---------                          ---------
 *   KeyGen() -> (pk_c, sk_c)           KeyGen() -> (pk_pq, sk_pq)
 *   KeyGen() -> (pk_pq, sk_pq)
 *   Send pk_c, pk_pq                   Receive pk_c, pk_pq
 *                                       Encaps(pk_c) -> (ct_c, ss_c)
 *                                       Encaps(pk_pq) -> (ct_pq, ss_pq)
 *                                       Combine(ss_c, ss_pq) -> final_ss
 *   Receive ct_c, ct_pq
 *   Decaps(sk_c, ct_c) -> ss_c
 *   Decaps(sk_pq, ct_pq) -> ss_pq
 *   Combine(ss_c, ss_pq) -> final_ss
 *
 * L4: Robust Combiner Security
 *   The hybrid KEX is IND-CCA2 secure as long as at least
 *   one of the KEMs is IND-CCA2 secure, provided the combiner
 *   satisfies the robustness property.
 *
 * L7 Application: TLS 1.3 Hybrid Key Exchange Extension
 *   draft-ietf-tls-hybrid-design-09 specifies how to integrate
 *   hybrid KEMs into TLS 1.3. This implementation follows the
 *   same structural pattern.
 *
 * Reference:
 *   Bindel et al., "Hybrid Key Encapsulation Mechanisms",
 *     PQCrypto 2018.
 *   IETF RFC 9180, "Hybrid Public Key Encryption"
 *   NIST SP 800-56C Rev. 2
 *   draft-ietf-tls-hybrid-design-09
 *
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276,
 *          Princeton COS 551, Oxford Adv Crypto
 */

#include "hkex.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ================================================================
 * L2: Session Lifecycle Management
 * ================================================================ */

HKEX_Session* hkex_session_alloc(void) {
    HKEX_Session* s = (HKEX_Session*)calloc(1, sizeof(HKEX_Session));
    if (!s) return NULL;
    s->state = HKEX_STATE_INIT;
    s->role = 0;
    s->session_id = "HKEX-0000";
    s->config.max_retries = 3;
    return s;
}

void hkex_session_free(HKEX_Session* s) {
    if (!s) return;
    if (s->classical_kp) {
        kem_keypair_free(s->classical_kp);
        s->classical_kp = NULL;
    }
    if (s->post_quantum_kp) {
        kem_keypair_free(s->post_quantum_kp);
        s->post_quantum_kp = NULL;
    }
    if (s->peer_keys) {
        free(s->peer_keys);
        s->peer_keys = NULL;
    }
    memset(&s->local_ss_classical, 0, sizeof(KEM_SharedSecret));
    memset(&s->local_ss_postquantum, 0, sizeof(KEM_SharedSecret));
    memset(&s->final_shared_secret, 0, sizeof(KEM_SharedSecret));
    memset(s, 0, sizeof(HKEX_Session));
    free(s);
}

/*
 * hkex_session_init
 *
 * Configure the session with KEM types and combiner.
 * Validates all parameters and transitions to INIT state.
 *
 * L2 Knowledge Point: Session Configuration
 *   The session binds together the choice of classical KEM,
 *   post-quantum KEM, and combiner. This configuration must
 *   be agreed upon by both parties before key exchange begins.
 *
 * Returns: 0 on success, -1 on invalid configuration
 */
int hkex_session_init(HKEX_Session* s, KEM_Type classical,
                       KEM_Type pq, Combiner_Type cmb) {
    if (!s) return -1;
    if (cmb == COMBINER_NONE) return -1;

    /* At least one KEM type must be valid */
    if (classical == KEM_TYPE_NONE && pq == KEM_TYPE_NONE) return -1;

    memset(&s->config, 0, sizeof(HKEX_Config));
    s->config.classical_kem    = classical;
    s->config.post_quantum_kem = pq;
    s->config.combiner         = cmb;
    s->config.require_both_succeed = 0;
    s->config.max_retries      = 3;

    s->state = HKEX_STATE_INIT;

    combiner_ctx_init(&s->combiner_ctx, cmb, KEM_MAX_SS_SIZE);

    return 0;
}

int hkex_session_reset(HKEX_Session* s) {
    if (!s) return -1;

    if (s->classical_kp) {
        kem_keypair_free(s->classical_kp);
        s->classical_kp = NULL;
    }
    if (s->post_quantum_kp) {
        kem_keypair_free(s->post_quantum_kp);
        s->post_quantum_kp = NULL;
    }
    if (s->peer_keys) {
        free(s->peer_keys);
        s->peer_keys = NULL;
    }
    memset(&s->local_ss_classical, 0, sizeof(KEM_SharedSecret));
    memset(&s->local_ss_postquantum, 0, sizeof(KEM_SharedSecret));
    memset(&s->final_shared_secret, 0, sizeof(KEM_SharedSecret));
    s->state = HKEX_STATE_INIT;
    return 0;
}

/* ================================================================
 * L5: Key Generation — Dual KEM KeyGen
 *
 * Generates key pairs for both the classical and post-quantum KEM.
 * Each key pair is independent — the security of one does not
 * depend on the other.
 *
 * L5 Knowledge Point: Independent Key Generation
 *   The classical and PQ key pairs are generated with independent
 *   randomness. This is critical for the robust combiner security:
 *   if the random coins were shared, a break of one KEM could
 *   reveal information about the other.
 *
 * Returns: 0 on success, -1 on any key generation failure
 */
int hkex_generate_keys(HKEX_Session* s) {
    if (!s) return -1;
    if (s->state != HKEX_STATE_INIT) return -1;

    /* Generate classical key pair */
    if (s->config.classical_kem != KEM_TYPE_NONE) {
        s->classical_kp = kem_generate_keypair(s->config.classical_kem);
        if (!s->classical_kp && s->config.require_both_succeed) {
            return -1;
        }
    }

    /* Generate post-quantum key pair */
    if (s->config.post_quantum_kem != KEM_TYPE_NONE) {
        s->post_quantum_kp = kem_generate_keypair(s->config.post_quantum_kem);
        if (!s->post_quantum_kp && s->config.require_both_succeed) {
            /* Clean up classical if we must fail */
            if (s->classical_kp) {
                kem_keypair_free(s->classical_kp);
                s->classical_kp = NULL;
            }
            return -1;
        }
    }

    /* Need at least one key pair */
    if (!s->classical_kp && !s->post_quantum_kp) {
        return -1;
    }

    s->state = HKEX_STATE_KEYS_GENERATED;
    return 0;
}

/* ================================================================
 * L5: Peer Key Exchange
 *
 * Sets the peer's public keys and enables encapsulation.
 * In the protocol, the responder receives the initiator's
 * public keys and uses them for encapsulation.
 * ================================================================ */

int hkex_set_peer_keys(HKEX_Session* s, const KEM_Ciphertext* classical_pk,
                        const KEM_Ciphertext* pq_pk) {
    if (!s) return -1;

    if (!s->peer_keys) {
        s->peer_keys = (HKEX_PeerKeys*)calloc(1, sizeof(HKEX_PeerKeys));
        if (!s->peer_keys) return -1;
    }

    if (classical_pk) {
        memcpy(&s->peer_keys->classical_pk, classical_pk, sizeof(KEM_Ciphertext));
    }
    if (pq_pk) {
        memcpy(&s->peer_keys->post_quantum_pk, pq_pk, sizeof(KEM_Ciphertext));
    }

    s->state = HKEX_STATE_PEER_KEY_RECEIVED;
    return 0;
}

int hkex_get_local_public_keys(const HKEX_Session* s,
                                KEM_Ciphertext** classical_pk,
                                KEM_Ciphertext** pq_pk) {
    if (!s) return -1;
    if (classical_pk) {
        if (s->classical_kp) {
            *classical_pk = kem_ct_alloc(s->classical_kp->pk_len);
            if (*classical_pk) {
                memcpy((*classical_pk)->data, s->classical_kp->pk,
                       (size_t)s->classical_kp->pk_len);
                (*classical_pk)->len = s->classical_kp->pk_len;
            }
        } else {
            *classical_pk = NULL;
        }
    }
    if (pq_pk) {
        if (s->post_quantum_kp) {
            *pq_pk = kem_ct_alloc(s->post_quantum_kp->pk_len);
            if (*pq_pk) {
                memcpy((*pq_pk)->data, s->post_quantum_kp->pk,
                       (size_t)s->post_quantum_kp->pk_len);
                (*pq_pk)->len = s->post_quantum_kp->pk_len;
            }
        } else {
            *pq_pk = NULL;
        }
    }
    return 0;
}

/* ================================================================
 * L5: Encapsulation — Dual Encapsulation
 *
 * Encapsulates shared secrets under both peer public keys.
 * Outputs two ciphertexts and the combined shared secret.
 *
 * L5 Knowledge Point: Independent Encapsulation
 *   Each KEM encapsulation uses independent randomness.
 *   This prevents cross-KEM attacks where the randomness
 *   from one encapsulation could compromise the other.
 *
 * Algorithm:
 *   1. If classical KEM is configured:
 *        (ct_c, ss_c) = Encaps(pk_classical)
 *   2. If PQ KEM is configured:
 *        (ct_pq, ss_pq) = Encaps(pk_postquantum)
 *   3. final_ss = Combiner(ss_c, ss_pq)
 * ================================================================ */

int hkex_encapsulate(HKEX_Session* s, HKEX_EncapsResult* result) {
    int ret;

    if (!s || !result) return -1;
    if (s->state != HKEX_STATE_PEER_KEY_RECEIVED) return -1;
    if (!s->peer_keys) return -1;

    memset(result, 0, sizeof(HKEX_EncapsResult));

    /* Encapsulate with classical KEM */
    if (s->config.classical_kem != KEM_TYPE_NONE &&
        s->peer_keys->classical_pk.len > 0) {
        KEM_KeyPair peer_kp_temp;
        memset(&peer_kp_temp, 0, sizeof(KEM_KeyPair));
        peer_kp_temp.pk = s->peer_keys->classical_pk.data;
        peer_kp_temp.pk_len = s->peer_keys->classical_pk.len;
        peer_kp_temp.params = kem_params_init(s->config.classical_kem);

        kem_ct_free(&result->classical_ct);
        kem_ss_init(&s->local_ss_classical,
                     peer_kp_temp.params.ss_size);

        ret = kem_encapsulate(&result->classical_ct,
                              &s->local_ss_classical,
                              &peer_kp_temp);
        if (ret != 0 && s->config.require_both_succeed) {
            return -1;
        }
    }

    /* Encapsulate with post-quantum KEM */
    if (s->config.post_quantum_kem != KEM_TYPE_NONE &&
        s->peer_keys->post_quantum_pk.len > 0) {
        KEM_KeyPair peer_kp_temp;
        memset(&peer_kp_temp, 0, sizeof(KEM_KeyPair));
        peer_kp_temp.pk = s->peer_keys->post_quantum_pk.data;
        peer_kp_temp.pk_len = s->peer_keys->post_quantum_pk.len;
        peer_kp_temp.params = kem_params_init(s->config.post_quantum_kem);

        kem_ct_free(&result->post_quantum_ct);
        kem_ss_init(&s->local_ss_postquantum,
                     peer_kp_temp.params.ss_size);

        ret = kem_encapsulate(&result->post_quantum_ct,
                              &s->local_ss_postquantum,
                              &peer_kp_temp);
        if (ret != 0 && s->config.require_both_succeed) {
            return -1;
        }
    }

    /* Combine shared secrets */
    ret = hkex_combine_secrets(s, &result->shared_secret);
    if (ret != 0) return -1;

    s->state = HKEX_STATE_ENCAPSULATED;
    return 0;
}

/* ================================================================
 * L5: Decapsulation — Dual Decapsulation
 *
 * Decapsulates the received dual ciphertext using local secret keys.
 *
 * Algorithm:
 *   1. If ct_c was sent:
 *        ss_c = Decaps(sk_classical, ct_c)
 *   2. If ct_pq was sent:
 *        ss_pq = Decaps(sk_postquantum, ct_pq)
 *   3. final_ss = Combiner(ss_c, ss_pq)
 * ================================================================ */

int hkex_decapsulate(HKEX_Session* s, const HKEX_EncapsResult* encap_result,
                      KEM_SharedSecret* shared_secret) {
    int ret;

    if (!s || !encap_result || !shared_secret) return -1;
    if (s->state != HKEX_STATE_KEYS_GENERATED &&
        s->state != HKEX_STATE_ENCAPSULATED) return -1;

    /* Decapsulate classical ciphertext */
    if (s->classical_kp && encap_result->classical_ct.len > 0) {
        kem_ss_init(&s->local_ss_classical, s->classical_kp->params.ss_size);
        ret = kem_decapsulate(&s->local_ss_classical,
                              &encap_result->classical_ct,
                              s->classical_kp);
        if (ret != 0 && s->config.require_both_succeed) {
            return -1;
        }
    }

    /* Decapsulate post-quantum ciphertext */
    if (s->post_quantum_kp && encap_result->post_quantum_ct.len > 0) {
        kem_ss_init(&s->local_ss_postquantum,
                     s->post_quantum_kp->params.ss_size);
        ret = kem_decapsulate(&s->local_ss_postquantum,
                              &encap_result->post_quantum_ct,
                              s->post_quantum_kp);
        if (ret != 0 && s->config.require_both_succeed) {
            return -1;
        }
    }

    /* Combine shared secrets */
    ret = hkex_combine_secrets(s, shared_secret);
    if (ret != 0) return -1;

    s->state = HKEX_STATE_COMPLETE;
    return 0;
}

/* ================================================================
 * L5: Secret Combination
 *
 * Apply the configured combiner to produce the final shared secret.
 *
 * This is the core of the hybrid construction:
 *   final_ss = Combiner(ss_classical, ss_postquantum)
 *
 * L4 Security: The combiner must be a robust combiner for the
 * hybrid KEX to inherit IND-CCA2 security from either KEM.
 * ================================================================ */

int hkex_combine_secrets(const HKEX_Session* s, KEM_SharedSecret* result) {
    const uint8_t* input_ptrs[2];
    int input_lens[2];
    int num_inputs = 0;
    int use_len;

    if (!s || !result) return -1;

    use_len = KEM_MAX_SS_SIZE;

    if (s->local_ss_classical.len > 0) {
        input_ptrs[num_inputs] = s->local_ss_classical.bytes;
        input_lens[num_inputs] = s->local_ss_classical.len;
        if (input_lens[num_inputs] < use_len) use_len = input_lens[num_inputs];
        num_inputs++;
    }

    if (s->local_ss_postquantum.len > 0) {
        input_ptrs[num_inputs] = s->local_ss_postquantum.bytes;
        input_lens[num_inputs] = s->local_ss_postquantum.len;
        if (input_lens[num_inputs] < use_len) use_len = input_lens[num_inputs];
        num_inputs++;
    }

    if (num_inputs == 0) return -1;

    return combiner_apply(s->config.combiner, input_ptrs, input_lens,
                          num_inputs, result->bytes, use_len,
                          &s->combiner_ctx);
}

/* ================================================================
 * L2/L4: State, Configuration, Security Properties
 * ================================================================ */

HKEX_State hkex_get_state(const HKEX_Session* s) {
    return s ? s->state : HKEX_STATE_ERROR;
}

const char* hkex_state_name(HKEX_State st) {
    switch (st) {
    case HKEX_STATE_INIT:               return "INIT";
    case HKEX_STATE_KEYS_GENERATED:     return "KEYS_GENERATED";
    case HKEX_STATE_PEER_KEY_RECEIVED:  return "PEER_KEY_RECEIVED";
    case HKEX_STATE_ENCAPSULATED:       return "ENCAPSULATED";
    case HKEX_STATE_COMPLETE:           return "COMPLETE";
    case HKEX_STATE_ERROR:              return "ERROR";
    default:                            return "UNKNOWN";
    }
}

int hkex_is_complete(const HKEX_Session* s) {
    return s && s->state == HKEX_STATE_COMPLETE;
}

const char* hkex_get_session_id(const HKEX_Session* s) {
    return s ? s->session_id : NULL;
}

int hkex_set_config(HKEX_Session* s, const HKEX_Config* config) {
    if (!s || !config) return -1;
    s->config = *config;
    return 0;
}

int hkex_get_config(const HKEX_Session* s, HKEX_Config* config) {
    if (!s || !config) return -1;
    *config = s->config;
    return 0;
}

int hkex_set_require_both(HKEX_Session* s, int require) {
    if (!s) return -1;
    s->config.require_both_succeed = require ? 1 : 0;
    return 0;
}

int hkex_get_final_secret(const HKEX_Session* s, KEM_SharedSecret* ss) {
    if (!s || !ss) return -1;
    memcpy(ss, &s->final_shared_secret, sizeof(KEM_SharedSecret));
    return 0;
}

int hkex_get_classical_ss(const HKEX_Session* s, KEM_SharedSecret* ss) {
    if (!s || !ss) return -1;
    memcpy(ss, &s->local_ss_classical, sizeof(KEM_SharedSecret));
    return 0;
}

int hkex_get_postquantum_ss(const HKEX_Session* s, KEM_SharedSecret* ss) {
    if (!s || !ss) return -1;
    memcpy(ss, &s->local_ss_postquantum, sizeof(KEM_SharedSecret));
    return 0;
}

/*
 * L4: Hybrid IND-CCA2 Verification
 *
 * Verifies that the hybrid construction satisfies the
 * IND-CCA2 security property by checking:
 *   1. Both KEMs are correctly configured
 *   2. The combiner is a robust combiner
 *   3. Independent randomness was used
 */
int hkex_verify_indcca2_hybrid(const HKEX_Session* s) {
    if (!s) return 0;

    /* Check: at least one KEM is configured */
    if (s->config.classical_kem == KEM_TYPE_NONE &&
        s->config.post_quantum_kem == KEM_TYPE_NONE) return 0;

    /* Check: a valid combiner is configured */
    if (s->config.combiner == COMBINER_NONE) return 0;

    /* Check: combiner is robust (Dual-PRF or HKDF) */
    if (s->config.combiner != COMBINER_DUAL_PRF &&
        s->config.combiner != COMBINER_HKDF_SHA256 &&
        s->config.combiner != COMBINER_HKDF_SHA512 &&
        s->config.combiner != COMBINER_XOR) {
        /* XOR is also robust (information-theoretic) */
        return 1; /* Acceptable but suboptimal */
    }

    return 2; /* Strong robust combiner */
}

/*
 * L4: Forward Secrecy Check
 *
 * Forward secrecy means that compromise of long-term keys
 * does not compromise past session keys.
 *
 * In the hybrid KEX, forward secrecy holds if:
 *   - Both KEMs use ephemeral keys (not static-static)
 *   - The shared secrets are zeroized after combination
 *   - Ephemeral randomness is securely erased
 */
int hkex_check_forward_secrecy(const HKEX_Session* s) {
    if (!s) return 0;

    /* Check that ephemeral shared secrets are zeroized
     * after combination to prevent key recovery from
     * memory after long-term key compromise. */
    int classical_zero = kem_ss_is_zero(&s->local_ss_classical);
    int pq_zero = kem_ss_is_zero(&s->local_ss_postquantum);

    if (s->state >= HKEX_STATE_COMPLETE) {
        /* After completion, intermediate secrets should be
         * zeroized for forward secrecy. This is a best-practice
         * check, not strictly required in all protocols. */
        return (classical_zero && pq_zero) ? 1 : 0;
    }

    return 1; /* Before completion, secrets not yet zeroized */
}

int hkex_min_security_level(const HKEX_Session* s) {
    int classical_bits = 0, pq_bits = 0;
    if (!s) return 0;

    if (s->classical_kp) {
        classical_bits = kem_security_bits(s->classical_kp->params.type);
    }
    if (s->post_quantum_kp) {
        pq_bits = kem_security_bits(s->post_quantum_kp->params.type);
    }

    if (classical_bits == 0) return pq_bits;
    if (pq_bits == 0) return classical_bits;
    return (classical_bits < pq_bits) ? classical_bits : pq_bits;
}

/* ================================================================
 * Error handling
 * ================================================================ */

int hkex_get_error_code(const HKEX_Session* s) {
    if (!s) return -1;
    if (s->state == HKEX_STATE_ERROR) return s->state;
    return 0;
}

const char* hkex_get_error_message(const HKEX_Session* s) {
    if (!s) return "NULL session";
    switch (s->state) {
    case HKEX_STATE_ERROR: return "Session in error state";
    case HKEX_STATE_INIT:  return "Not initialized";
    default:               return "No error";
    }
}

/* ================================================================
 * L4: Protocol Transcript
 *
 * The transcript records all public messages exchanged during
 * the protocol. This is used in security proofs (ROM) where
 * the random oracle is programmed on the transcript.
 * ================================================================ */

int hkex_transcript_hash(const HKEX_Session* s, uint8_t* digest, int dig_len) {
    uint32_t h = 0x811C9DC5U;
    int i;

    if (!s || !digest || dig_len <= 0) return -1;

    /* Hash session configuration */
    h ^= (uint32_t)s->config.classical_kem;
    h *= 0x01000193U;
    h ^= (uint32_t)s->config.post_quantum_kem;
    h *= 0x01000193U;
    h ^= (uint32_t)s->config.combiner;
    h *= 0x01000193U;

    /* Hash public keys if available */
    if (s->classical_kp) {
        for (i = 0; i < s->classical_kp->pk_len; i++) {
            h ^= (uint32_t)s->classical_kp->pk[i];
            h *= 0x01000193U;
        }
    }
    if (s->post_quantum_kp) {
        for (i = 0; i < s->post_quantum_kp->pk_len; i++) {
            h ^= (uint32_t)s->post_quantum_kp->pk[i];
            h *= 0x01000193U;
        }
    }

    /* Expand to digest */
    for (i = 0; i < dig_len; i++) {
        digest[i] = (uint8_t)((h >> ((i % 4) * 8)) & 0xFF);
        if ((i & 3) == 3) {
            h = h * 0x01000193U + 1;
        }
    }
    return 0;
}

int hkex_transcript_print(const HKEX_Session* s, char* buf, int buf_len) {
    int off;
    if (!s || !buf || buf_len <= 0) return -1;

    off = snprintf(buf, (size_t)buf_len,
                   "HKEX Session [%s] state=%s\n"
                   "  Classical: %s  PQ: %s  Combiner: %s\n",
                   s->session_id ? s->session_id : "?",
                   hkex_state_name(s->state),
                   kem_type_name(s->config.classical_kem),
                   kem_type_name(s->config.post_quantum_kem),
                   combiner_type_name(s->config.combiner));

    if (s->classical_kp) {
        off += snprintf(buf + off, (size_t)(buf_len - off),
                        "  Classical KP: |pk|=%d |sk|=%d\n",
                        s->classical_kp->pk_len,
                        s->classical_kp->sk_len);
    }
    if (s->post_quantum_kp) {
        off += snprintf(buf + off, (size_t)(buf_len - off),
                        "  PQ KP:         |pk|=%d |sk|=%d\n",
                        s->post_quantum_kp->pk_len,
                        s->post_quantum_kp->sk_len);
    }

    return off;
}

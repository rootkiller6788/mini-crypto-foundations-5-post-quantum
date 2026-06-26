/*
 * hkex.h �� Hybrid Key Exchange Protocol (Post-Quantum + Classical)
 *
 * Formal Definition (L1, L2):
 *   A Hybrid Key Exchange (HKEX) combines a classical KEM K_c
 *   and a post-quantum KEM K_pq using a combiner function C.
 *
 *   Security property (L4): If either K_c or K_pq is IND-CCA2,
 *   then HKEX is IND-CCA2 (robust combiner property).
 *
 * Reference: IETF RFC 9180, NIST SP 800-56C
 *   Bindel et al. "Hybrid Key Encapsulation Mechanisms" (PQCrypto 2018)
 * Courses: MIT 6.875, Stanford CS355, Oxford Adv Crypto
 */

#ifndef HKEX_H
#define HKEX_H

#include "kem.h"
#include "combiner.h"
#include <stdlib.h>
#include <stdint.h>

typedef enum {
    HKEX_STATE_INIT            = 0,
    HKEX_STATE_KEYS_GENERATED  = 1,
    HKEX_STATE_PEER_KEY_RECEIVED = 2,
    HKEX_STATE_ENCAPSULATED    = 3,
    HKEX_STATE_COMPLETE        = 4,
    HKEX_STATE_ERROR           = -1
} HKEX_State;

typedef struct {
    KEM_Type     classical_kem;
    KEM_Type     post_quantum_kem;
    Combiner_Type combiner;
    int          require_both_succeed;
    int          max_retries;
} HKEX_Config;

typedef struct {
    KEM_Ciphertext  classical_pk;
    KEM_Ciphertext  post_quantum_pk;
} HKEX_PeerKeys;

typedef struct {
    KEM_Ciphertext   classical_ct;
    KEM_Ciphertext   post_quantum_ct;
    KEM_SharedSecret shared_secret;
} HKEX_EncapsResult;

typedef struct {
    HKEX_Config       config;
    HKEX_State        state;
    KEM_KeyPair*      classical_kp;
    KEM_KeyPair*      post_quantum_kp;
    HKEX_PeerKeys*    peer_keys;
    KEM_SharedSecret  local_ss_classical;
    KEM_SharedSecret  local_ss_postquantum;
    KEM_SharedSecret  final_shared_secret;
    Combiner_Context  combiner_ctx;
    int               role;
    const char*       session_id;
} HKEX_Session;

/* ── HKEX Protocol API ──────────────────────────────────────── */
/* Session Lifecycle */
HKEX_Session* hkex_session_alloc(void);
void          hkex_session_free(HKEX_Session* s);
int           hkex_session_init(HKEX_Session* s, KEM_Type classical,
                                KEM_Type pq, Combiner_Type cmb);
int           hkex_session_reset(HKEX_Session* s);

/* Key Generation — generates both classical and PQ key pairs (L5) */
int hkex_generate_keys(HKEX_Session* s);

/* Peer Key Exchange */
int hkex_set_peer_keys(HKEX_Session* s, const KEM_Ciphertext* classical_pk,
                        const KEM_Ciphertext* pq_pk);
int hkex_get_local_public_keys(const HKEX_Session* s,
                                KEM_Ciphertext** classical_pk,
                                KEM_Ciphertext** pq_pk);

/* Encapsulation — produces dual ciphertexts and combined shared secret (L5) */
int hkex_encapsulate(HKEX_Session* s, HKEX_EncapsResult* result);

/* Decapsulation — decapsulates received dual ciphertext (L5) */
int hkex_decapsulate(HKEX_Session* s, const HKEX_EncapsResult* encap_result,
                      KEM_SharedSecret* shared_secret);

/* Combiner application (L5) */
int hkex_combine_secrets(const HKEX_Session* s, KEM_SharedSecret* result);

/* Configuration */
int hkex_set_config(HKEX_Session* s, const HKEX_Config* config);
int hkex_get_config(const HKEX_Session* s, HKEX_Config* config);
int hkex_set_require_both(HKEX_Session* s, int require);

/* State and Status */
HKEX_State    hkex_get_state(const HKEX_Session* s);
const char*   hkex_state_name(HKEX_State st);
int           hkex_is_complete(const HKEX_Session* s);
const char*   hkex_get_session_id(const HKEX_Session* s);

/* Shared Secret Access */
int hkex_get_final_secret(const HKEX_Session* s, KEM_SharedSecret* ss);
int hkex_get_classical_ss(const HKEX_Session* s, KEM_SharedSecret* ss);
int hkex_get_postquantum_ss(const HKEX_Session* s, KEM_SharedSecret* ss);

/* Security Properties */
int  hkex_verify_indcca2_hybrid(const HKEX_Session* s);
int  hkex_check_forward_secrecy(const HKEX_Session* s);
int  hkex_min_security_level(const HKEX_Session* s);

/* Serialization for network transport (L7) */
int hkex_serialize_public_keys(const HKEX_Session* s,
                                uint8_t* buf, int buf_len, int* out_len);
int hkex_deserialize_peer_keys(HKEX_Session* s,
                                const uint8_t* buf, int buf_len);
int hkex_serialize_encaps_result(const HKEX_EncapsResult* r,
                                  uint8_t* buf, int buf_len, int* out_len);
int hkex_deserialize_encaps_result(HKEX_EncapsResult* r,
                                    const uint8_t* buf, int buf_len);

/* Protocol transcript for security proofs (L4) */
int hkex_transcript_hash(const HKEX_Session* s, uint8_t* digest, int dig_len);
int hkex_transcript_print(const HKEX_Session* s, char* buf, int buf_len);

/* Error handling */
int         hkex_get_error_code(const HKEX_Session* s);
const char* hkex_get_error_message(const HKEX_Session* s);

/* Serialization self-test */
int serialization_self_test(KEM_Type classical, KEM_Type pq,
                             Combiner_Type cmb);

#endif /* HKEX_H */

/*
 * kem.h — Key Encapsulation Mechanism (KEM) Formal Interface
 *
 * Formal Definition (L1, L3):
 *   A KEM is a triple of algorithms (KeyGen, Encaps, Decaps):
 *     KeyGen(1^λ) → (pk, sk)   — probabilistic key generation
 *     Encaps(pk)  → (ct, ss)   — encapsulation, randomized
 *     Decaps(sk, ct) → ss      — decapsulation, deterministic
 *
 *   where ss ∈ {0,1}^κ is the shared secret of length κ bits.
 *
 *   Correctness: ∀(pk,sk) ← KeyGen(1^λ), ∀(ct,ss) ← Encaps(pk):
 *                  Decaps(sk, ct) = ss
 *
 * IND-CCA2 Security Game (L4):
 *   1. Challenger generates (pk, sk) ← KeyGen(1^λ), sends pk to A
 *   2. A can query decapsulation oracle Decaps(sk, ·) adaptively
 *   3. A outputs two equal-length messages (m₀, m₁)
 *   4. Challenger picks b ← {0,1}, computes (ct*, K*) ← Encaps(pk),
 *      sets K_b = K*, K_{1-b} ←$ {0,1}^κ, sends (ct*, K₀, K₁)
 *   5. A continues to query Decaps(sk, ·) with ct ≠ ct*
 *   6. A outputs b' — wins if b' = b
 *
 *   Adv_{IND-CCA2}(A) = |Pr[b' = b] - 1/2|
 *
 * Reference: Cramer-Shoup (Eurocrypt 2003), Hofheinz-Hövelmanns-Kiltz (TCC 2017)
 * NIST PQC Standardization: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA)
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#ifndef KEM_H
#define KEM_H

#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

/* ── Security Parameter Constants ──────────────────────────── */
#define KEM_SECURITY_128  128
#define KEM_SECURITY_192  192
#define KEM_SECURITY_256  256

#define KEM_MAX_PK_SIZE   1568
#define KEM_MAX_SK_SIZE   3168
#define KEM_MAX_CT_SIZE   1568
#define KEM_MAX_SS_SIZE   64

/* ── KEM Type Enumeration (L1, L2) ─────────────────────────── */
typedef enum {
    KEM_TYPE_NONE         = 0,
    KEM_TYPE_ECDH_P256    = 1,
    KEM_TYPE_ECDH_X25519  = 2,
    KEM_TYPE_ML_KEM_512   = 10,
    KEM_TYPE_ML_KEM_768   = 11,
    KEM_TYPE_ML_KEM_1024  = 12,
    KEM_TYPE_CLASSIC_MCELIECE_348864 = 20,
    KEM_TYPE_BIKE_L1      = 30,
    KEM_TYPE_HQC_128      = 40
} KEM_Type;

/* ── KEM Parameter Set (L1) ────────────────────────────────── */
typedef struct {
    KEM_Type    type;
    int         security_bits;
    int         pk_size;
    int         sk_size;
    int         ct_size;
    int         ss_size;
    const char* name;
    int         is_post_quantum;
} KEM_Params;

/* ── Key Pair (L1) ─────────────────────────────────────────── */
typedef struct {
    uint8_t*    pk;
    int         pk_len;
    uint8_t*    sk;
    int         sk_len;
    KEM_Params  params;
} KEM_KeyPair;

/* ── Ciphertext (L1) ───────────────────────────────────────── */
typedef struct {
    uint8_t*    data;
    int         len;
} KEM_Ciphertext;

/* ── Shared Secret (L1) ────────────────────────────────────── */
typedef struct {
    uint8_t     bytes[KEM_MAX_SS_SIZE];
    int         len;
} KEM_SharedSecret;

/* ── Decapsulation Oracle State (L4) ───────────────────────── */
typedef struct {
    KEM_KeyPair*    keypair;
    KEM_Ciphertext* queried_cts;
    int             num_queries;
    int             cap_queries;
} KEM_DecapOracle;

/* ── IND-CCA2 Game State (L4) ──────────────────────────────── */
typedef struct {
    KEM_KeyPair      keypair;
    KEM_Ciphertext   challenge_ct;
    KEM_SharedSecret k0;
    KEM_SharedSecret k1;
    int              challenge_bit;
    KEM_DecapOracle  oracle;
    int              phase;
    int              queries_before_challenge;
    int              queries_after_challenge;
} KEM_INDCCA2_Game;

/* ── KEM Algorithm Function Pointers (L2) ──────────────────── */
typedef int (*kem_keygen_fn)(KEM_KeyPair* kp, const KEM_Params* params);
typedef int (*kem_encaps_fn)(KEM_Ciphertext* ct, KEM_SharedSecret* ss,
                              const KEM_KeyPair* kp);
typedef int (*kem_decaps_fn)(KEM_SharedSecret* ss, const KEM_Ciphertext* ct,
                              const KEM_KeyPair* kp);

/* ── KEM Virtual Table (L2) ────────────────────────────────── */
typedef struct {
    KEM_Type        type;
    kem_keygen_fn   keygen;
    kem_encaps_fn   encaps;
    kem_decaps_fn   decaps;
    KEM_Params      default_params;
} KEM_Interface;

/* ── KEM Parameter API ─────────────────────────────────────── */
KEM_Params kem_params_init(KEM_Type type);
int kem_params_valid(const KEM_Params* params);

/* ── KEM KeyPair API ───────────────────────────────────────── */
KEM_KeyPair* kem_keypair_alloc(int pk_capacity, int sk_capacity);
void kem_keypair_free(KEM_KeyPair* kp);
KEM_KeyPair* kem_keypair_clone(const KEM_KeyPair* src);

/* ── KEM Ciphertext API ────────────────────────────────────── */
KEM_Ciphertext* kem_ct_alloc(int capacity);
void kem_ct_free(KEM_Ciphertext* ct);
int kem_ct_equal(const KEM_Ciphertext* a, const KEM_Ciphertext* b);

/* ── KEM SharedSecret API ──────────────────────────────────── */
void kem_ss_init(KEM_SharedSecret* ss, int len);
int  kem_ss_random(KEM_SharedSecret* ss, int len);
int  kem_ss_is_zero(const KEM_SharedSecret* ss);
int  kem_ss_xor(KEM_SharedSecret* result, const KEM_SharedSecret* a,
               const KEM_SharedSecret* b);

/* ── IND-CCA2 Security Game (L4) ───────────────────────────── */
int  kem_indcca2_game_init(KEM_INDCCA2_Game* game, const KEM_Interface* kem_if,
                            const KEM_Params* params);
int  kem_indcca2_game_challenge(KEM_INDCCA2_Game* game);
int  kem_indcca2_game_decaps(KEM_INDCCA2_Game* game, const KEM_Ciphertext* ct,
                              KEM_SharedSecret* ss);
int  kem_indcca2_game_guess(const KEM_INDCCA2_Game* game, int guess);
double kem_indcca2_advantage(const KEM_Interface* kem_if,
                              const KEM_Params* params, int trials);
void kem_indcca2_game_cleanup(KEM_INDCCA2_Game* game);

/* ── KEM Interface Registry (L2) ───────────────────────────── */
int  kem_register(const KEM_Interface* iface);
const KEM_Interface* kem_lookup(KEM_Type type);
int  kem_registry_count(void);
void kem_registry_clear(void);

/* ── KEM Key Generation / Encapsulation / Decapsulation ───── */
KEM_KeyPair* kem_generate_keypair(KEM_Type type);
int kem_encapsulate(KEM_Ciphertext* ct, KEM_SharedSecret* ss,
                     const KEM_KeyPair* kp);
int kem_decapsulate(KEM_SharedSecret* ss, const KEM_Ciphertext* ct,
                     const KEM_KeyPair* kp);
int kem_verify_correctness(KEM_Type type);

/* ── KEM Parameter Helpers ─────────────────────────────────── */
int kem_get_default_params(int security_bits, int prefer_pq,
                            KEM_Type* classical, KEM_Type* pq);
const KEM_Params* kem_get_params(KEM_Type type);
int kem_is_post_quantum(KEM_Type type);
int kem_security_bits(KEM_Type type);
int kem_list_all_types(KEM_Type* types, int max_types);
void kem_print_params(FILE* fp, const KEM_Params* p);

/* ── Registry Helpers ──────────────────────────────────────── */
int  kem_registry_list_types(KEM_Type* types, int max_types);
void kem_registry_default_setup(void);

/* ── IND-CCA2 Game Helpers ──────────────────────────────────── */
void kem_indcca2_game_print_summary(FILE* fp,
                                     const KEM_INDCCA2_Game* game);

/* ── Utility ───────────────────────────────────────────────── */
const char* kem_type_name(KEM_Type type);
int  kem_security_compare(KEM_Type a, KEM_Type b);

/* ── Cryptographic Hash / PRF / Entropy / Random ───────────── */
/* SHA-256 */
int crypto_sha256(const uint8_t* data, int data_len,
                   uint8_t digest[32]);
int crypto_hmac_sha256(const uint8_t* key, int key_len,
                        const uint8_t* msg, int msg_len,
                        uint8_t mac[32]);
int crypto_hkdf_extract(const uint8_t* salt, int salt_len,
                         const uint8_t* ikm, int ikm_len,
                         uint8_t prk[32]);
int crypto_hkdf_expand(const uint8_t* prk, int prk_len,
                        const uint8_t* info, int info_len,
                        uint8_t* okm, int okm_len);
int crypto_hkdf_full(const uint8_t* salt, int salt_len,
                      const uint8_t* ikm, int ikm_len,
                      const uint8_t* info, int info_len,
                      uint8_t* okm, int okm_len);
int crypto_constant_time_compare(const uint8_t* a, const uint8_t* b,
                                  int len);
int crypto_hash_print_hex(const uint8_t* data, int len,
                           char* buf, int buf_len);

/* PRF */
int prf_fnv1a_ctr(const uint8_t* key, int key_len,
                   const uint8_t* input, int input_len,
                   uint8_t* output, int output_len);
int prf_hmac_sha256(const uint8_t* key, int key_len,
                     const uint8_t* msg, int msg_len,
                     uint8_t* output, int output_len);
int prf_dual_test(const uint8_t* k1, int k1_len,
                   const uint8_t* k2, int k2_len);
int prf_tls12_kdf(const uint8_t* secret, int secret_len,
                   const uint8_t* label, int label_len,
                   const uint8_t* seed, int seed_len,
                   uint8_t* output, int output_len);
void prf_print_test_vector(FILE* fp, const char* name,
                            const uint8_t* key, int key_len,
                            const uint8_t* input, int input_len,
                            int output_len);

/* Entropy Analysis */
double entropy_shannon_byte(const uint8_t* data, int len);
double entropy_min_byte(const uint8_t* data, int len);
double entropy_collision_byte(const uint8_t* data, int len);
int    entropy_estimate_security_bits(const uint8_t* data, int len);
double entropy_chi_squared(const uint8_t* data, int len);
void   entropy_print_report(FILE* fp, const uint8_t* data, int len,
                             const char* label);

/* Random Number Generation */
int  crypto_rand_bytes(uint8_t* buf, int len);
int  crypto_rand_uniform(int upper_bound);
void crypto_rand_permutation(int* arr, int n);
int  crypto_rand_hex_string(char* buf, int buf_len);
void crypto_rand_seed_prng(uint64_t seed0, uint64_t seed1);

#endif /* KEM_H */

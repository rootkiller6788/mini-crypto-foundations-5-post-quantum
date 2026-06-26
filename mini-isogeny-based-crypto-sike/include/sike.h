/**
 * @file sike.h
 * @brief SIKE (Supersingular Isogeny Key Encapsulation) protocol
 *
 * SIKE is a post-quantum key encapsulation mechanism (KEM) based on
 * the Supersingular Isogeny Diffie-Hellman (SIDH) protocol.
 *
 * Protocol overview:
 *   KeyGen:   Alice generates (sk_A, pk_A), Bob generates (sk_B, pk_B)
 *   Encaps:   Given pk_A, generate shared secret ss and ciphertext ct
 *   Decaps:   Given sk_A, pk_A, ct, recover shared secret ss
 *
 * The IND-CCA security of SIKE relies on:
 * - The hardness of the Supersingular Isogeny Problem (SIP)
 * - The hardness of the Computational Supersingular Isogeny (CSSI) problem
 * - Fujisaki-Okamoto transform for CCA security
 *
 * L1 Definitions: KEM, KeyGen, Encaps, Decaps, shared secret, ciphertext
 * L2 Core Concepts: IND-CCA security, Fujisaki-Okamoto transform, ephemeral keys
 * L3 Math Structures: supersingular isogeny graph, j-invariant as shared secret
 * L4 Fundamental Laws: Deuring's correspondence (supersingular curve ↔ quaternion order)
 * L5 Algorithms: SIDH key exchange, SIKE KEM protocol, SHAKE-128/256 hashing
 * L6 Canonical Problems: Supersingular Isogeny Problem, CSSI, SSDDH
 * L7 Applications: post-quantum TLS, hybrid key exchange, PQC migration
 *
 * Course References:
 * - MIT 6.875: Post-quantum cryptography (SIKE round 3 NIST submission)
 * - Stanford CS355: Isogeny-based cryptography foundations
 * - Cambridge Part III: SIDH and key exchange
 * - ETH 263-4650: Advanced complexity in cryptographic protocols
 *
 * @see Jao & De Feo (2011) "Towards Quantum-Resistant Cryptosystems"
 * @see Azarderakhsh et al. (2020) "SIKE: Supersingular Isogeny Key Encapsulation"
 * @see NIST PQC Round 3: SIKE specification
 */

#ifndef SIKE_H
#define SIKE_H

#include "isogeny.h"
#include <stdint.h>
#include <stddef.h>

/* ===== L1: Key size definitions ===== */

/** Maximum private key size in bytes */
#define SIKE_PRIVATE_KEY_BYTES     48

/** Maximum public key size in bytes */
#define SIKE_PUBLIC_KEY_BYTES      256

/** Maximum ciphertext size in bytes */
#define SIKE_CIPHERTEXT_BYTES      256

/** Shared secret size in bytes (256 bits = 32 bytes) */
#define SIKE_SHARED_SECRET_BYTES   32

/* ===== L1: SIKE key structures ===== */

/**
 * SIKE private key.
 *
 * Structure:
 *   - secret scalar k (used to define kernel point)
 *   - seed for randomness (used in CCA transform)
 */
typedef struct {
    uint8_t data[SIKE_PRIVATE_KEY_BYTES];
    size_t  len;  /**< Actual length of private key data */
} sike_privkey_t;

/**
 * SIKE public key.
 *
 * Structure:
 *   - Montgomery curve coefficient A (or j-invariant) of the public isogenous curve
 *   - Images of the partner's basis points under the secret isogeny
 *   - Additional hash commitment for CCA transform
 */
typedef struct {
    uint8_t data[SIKE_PUBLIC_KEY_BYTES];
    size_t  len;  /**< Actual length of public key data */
} sike_pubkey_t;

/**
 * SIKE ciphertext (encapsulation output).
 *
 * Structure:
 *   - Ephemeral public key (curve + evaluated points)
 *   - Encapsulated symmetric key material
 */
typedef struct {
    uint8_t data[SIKE_CIPHERTEXT_BYTES];
    size_t  len;  /**< Actual length of ciphertext data */
} sike_ciphertext_t;

/**
 * SIKE shared secret.
 */
typedef struct {
    uint8_t data[SIKE_SHARED_SECRET_BYTES];
} sike_ss_t;

/* ===== L1: SIKE parameter set ===== */

/** SIKE parameter set identifiers */
typedef enum {
    SIKE_P434 = 0,  /**< NIST Level 1: p = 2^216 * 3^137 - 1 (434-bit prime) */
    SIKE_P503 = 1,  /**< NIST Level 2: p = 2^250 * 3^159 - 1 (503-bit prime) */
    SIKE_P610 = 2,  /**< NIST Level 3: p = 2^305 * 3^192 - 1 (610-bit prime) */
    SIKE_P751 = 3,  /**< NIST Level 5: p = 2^372 * 3^239 - 1 (751-bit prime) */
    SIKE_TOY  = 4   /**< Toy example: p = 2^4 * 3^3 - 1 = 431 */
} sike_param_id_t;

/**
 * Full SIKE parameter context.
 *
 * Contains the curve, basis points, exponents, and all precomputed
 * values needed for SIKE operations.
 */
typedef struct {
    sike_param_id_t id;       /**< Parameter set identifier */
    sike_params_t   params;   /**< SIKE prime and curve parameters */
    /** Precomputed optimal strategies for 2^e and 3^e isogenies */
    strategy_t     *strategy_2;  /**< Optimal strategy for Alice (2^eA) */
    strategy_t     *strategy_3;  /**< Optimal strategy for Bob (3^eB)   */
} sike_ctx_t;

/* ===== L5: SIKE KEM Operations ===== */

/**
 * Initialize a SIKE context with a specific parameter set.
 *
 * Precomputes the optimal isogeny strategies and initializes the
 * starting supersingular Montgomery curve.
 *
 * @param ctx  Output SIKE context (must be freed with sike_free)
 * @param id   Parameter set identifier
 * @return 1 on success, 0 on invalid parameter set
 */
int sike_init(sike_ctx_t *ctx, sike_param_id_t id);

/**
 * Release resources allocated by sike_init.
 */
void sike_free(sike_ctx_t *ctx);

/**
 * SIKE Key Generation (Alice's side).
 *
 * Generates a private/public key pair for the SIKE KEM.
 *
 * Algorithm:
 *   1. Generate random scalar sk ∈ [0, 2^eA)
 *   2. Compute kernel point K_A = P_A + [sk] * Q_A
 *   3. Compute isogeny φ_A: E_0 → E_A with kernel ⟨K_A⟩ of degree 2^eA
 *   4. Compute images φ_A(P_B), φ_A(Q_B) of Bob's basis points
 *   5. pk = (E_A, φ_A(P_B), φ_A(Q_B))
 *   6. sk = (sk_value, additional_seed)
 *
 * Note: In practice, Alice and Bob each generate their own keypair.
 * For the KEM, the encapsulator uses the receiver's public key.
 *
 * @param pk   Output public key
 * @param sk   Output private key
 * @param ctx  SIKE context with parameters
 * @return 1 on success
 */
int sike_keygen(sike_pubkey_t *pk, sike_privkey_t *sk, sike_ctx_t *ctx);

/**
 * SIKE Encapsulation.
 *
 * Given a public key, generates a shared secret and a ciphertext.
 *
 * Algorithm (Fujisaki-Okamoto transform):
 *   1. Generate random message m
 *   2. Compute ephemeral key r = G(m || pk)  (G = SHAKE-128 hash)
 *   3. Use r as Bob's secret scalar
 *   4. Compute Bob's ephemeral isogeny φ_B: E_0 → E_B
 *   5. Using pk = (E_A, φ_A(P_B), φ_A(Q_B)), compute the
 *      image curve E_AB = φ_B(E_A) via isogeny from E_B
 *      with kernel ⟨φ_A(P_B) + [r] * φ_A(Q_B)⟩
 *   6. shared_secret = F(j(E_AB))  (F = SHAKE-256 hash of j-invariant)
 *   7. ct = (E_B, φ_B(P_A), φ_B(Q_A))
 *
 * @param ss   Output shared secret (SIKE_SHARED_SECRET_BYTES)
 * @param ct   Output ciphertext
 * @param pk   Recipient's public key
 * @param ctx  SIKE context
 * @return 1 on success
 */
int sike_encaps(sike_ss_t *ss, sike_ciphertext_t *ct,
                const sike_pubkey_t *pk, sike_ctx_t *ctx);

/**
 * SIKE Decapsulation.
 *
 * Given a private key and ciphertext, recovers the shared secret.
 *
 * Algorithm:
 *   1. Parse ct = (E_B, φ_B(P_A), φ_B(Q_A))
 *   2. Using sk (Alice's secret scalar), compute the isogeny from E_B
 *      with kernel ⟨φ_B(P_A) + [sk] * φ_B(Q_A)⟩
 *   3. Recover E_AB = resulting isogenous curve
 *   4. shared_secret = F(j(E_AB))
 *   5. For CCA security: re-encrypt and verify consistency
 *      (Fujisaki-Okamoto implicit rejection)
 *
 * @param ss   Output shared secret
 * @param ct   Ciphertext to decapsulate
 * @param sk   Recipient's private key
 * @param ctx  SIKE context
 * @return 1 on success, 0 if decapsulation fails (invalid ciphertext)
 */
int sike_decaps(sike_ss_t *ss, const sike_ciphertext_t *ct,
                const sike_privkey_t *sk, sike_ctx_t *ctx);

/* ===== L5: Core SIDH exchange (building block) ===== */

/**
 * SIDH key exchange: given a secret scalar, compute public key.
 *
 * This is the core operation: compute an ℓ^{e}-isogeny from the
 * starting curve using the kernel point defined by the secret scalar.
 *
 * Alice's operation:
 *   kernel = P_A + [sk] * Q_A
 *   Compute 2^eA-isogeny φ_A with kernel ⟨kernel⟩
 *   Output: (codomain curve E_A, φ_A(P_B), φ_A(Q_B))
 *
 * Bob's operation:
 *   kernel = P_B + [sk] * Q_B
 *   Compute 3^eB-isogeny φ_B with kernel ⟨kernel⟩
 *   Output: (codomain curve E_B, φ_B(P_A), φ_B(Q_A))
 *
 * @param A_out        Output Montgomery coefficient of public curve
 * @param img_P        Output image of partner's first basis point
 * @param img_Q        Output image of partner's second basis point
 * @param sk           Secret scalar
 * @param P, Q         Own basis points (on starting curve)
 * @param e            Isogeny exponent
 * @param is_alice     1 for Alice (2^e isogeny), 0 for Bob (3^e isogeny)
 * @param ctx          SIKE context
 * @return 1 on success
 */
int sike_compute_public_key(fp2_t *A_out,
                             mont_pt_fp2_t *img_P,
                             mont_pt_fp2_t *img_Q,
                             uint64_t sk,
                             const mont_pt_fp2_t *P,
                             const mont_pt_fp2_t *Q,
                             size_t e, int is_alice,
                             sike_ctx_t *ctx);

/**
 * SIDH key exchange: compute shared secret from partner's public key.
 *
 * Given partner's public key (codomain curve + images of basis points)
 * and own secret scalar, compute the shared j-invariant.
 *
 * Alice's step 2:
 *   Partner public key = (E_B, φ_B(P_A), φ_B(Q_A))
 *   kernel = φ_B(P_A) + [sk_A] * φ_B(Q_A)  (on E_B)
 *   Compute isogeny with kernel ⟨kernel⟩ on E_B → E_BA
 *   Output: j(E_BA)
 *
 * Bob's step 2:
 *   Partner public key = (E_A, φ_A(P_B), φ_A(Q_B))
 *   kernel = φ_A(P_B) + [sk_B] * φ_A(Q_B)  (on E_A)
 *   Compute isogeny with kernel ⟨kernel⟩ on E_A → E_AB
 *   Output: j(E_AB)
 *
 * Theorem: j(E_BA) = j(E_AB) (commutativity of isogeny composition)
 *   This follows from the commutativity of the SIDH square:
 *   E_0 →φ_A→ E_A →φ'_B→ E_BA  ≅  E_0 →φ_B→ E_B →φ'_A→ E_AB
 *
 * @param j_out        Output j-invariant (shared secret)
 * @param partner_A    Partner's public Montgomery coefficient
 * @param partner_img_P Partner's image of own first basis point
 * @param partner_img_Q Partner's image of own second basis point
 * @param sk            Own secret scalar
 * @param e             Own isogeny exponent
 * @param is_alice      1 if we are Alice, 0 if Bob
 * @param ctx           SIKE context
 * @return 1 on success
 */
int sike_compute_shared_secret(fp2_t *j_out,
                                const fp2_t *partner_A,
                                const mont_pt_fp2_t *partner_img_P,
                                const mont_pt_fp2_t *partner_img_Q,
                                uint64_t sk, size_t e, int is_alice,
                                sike_ctx_t *ctx);

/* ===== L5: Serialization ===== */

/**
 * Serialize a SIKE public key to bytes.
 *
 * The serialization format is compatible with the NIST SIKE submission:
 *   - Curve A coefficient (FP2 encoded)
 *   - φ(P) point (FP2 projective coordinates)
 *   - φ(Q) point (FP2 projective coordinates)
 *
 * @param buf   Output byte buffer (must be SIKE_PUBLIC_KEY_BYTES)
 * @param A     Montgomery coefficient of public isogenous curve
 * @param img_P Image of partner's first basis point
 * @param img_Q Image of partner's second basis point
 * @param ctx   SIKE context
 * @return Number of bytes written
 */
size_t sike_serialize_pubkey(uint8_t *buf,
                              const fp2_t *A,
                              const mont_pt_fp2_t *img_P,
                              const mont_pt_fp2_t *img_Q,
                              sike_ctx_t *ctx);

/**
 * Deserialize a SIKE public key from bytes.
 *
 * @param A     Output Montgomery coefficient
 * @param img_P Output image of partner's first basis point
 * @param img_Q Output image of partner's second basis point
 * @param buf   Input byte buffer
 * @param len   Buffer length
 * @param ctx   SIKE context
 * @return 1 on success, 0 on parse error
 */
int sike_deserialize_pubkey(fp2_t *A,
                             mont_pt_fp2_t *img_P,
                             mont_pt_fp2_t *img_Q,
                             const uint8_t *buf, size_t len,
                             sike_ctx_t *ctx);

/**
 * Hash function to derive shared secret from j-invariant.
 *
 * Uses SHAKE-256 (specified by NIST SIKE submission):
 *   ss = SHAKE-256(j_re || j_im || curve_modulus_info)
 *
 * @param ss   Output shared secret (SIKE_SHARED_SECRET_BYTES)
 * @param j    j-invariant of the shared curve
 * @param p    Prime modulus
 */
void sike_hash_j(sike_ss_t *ss, const fp2_t *j, fp_t p);

/**
 * Generate a random secret scalar for key generation.
 *
 * The scalar must be uniformly random in [0, 2^e) for security.
 * For CCA security, the scalar is derived from a hash of the message.
 *
 * @return Random scalar in [0, 2^e)
 */
uint64_t sike_random_scalar(size_t e);

/**
 * Constant-time comparison of two shared secrets.
 *
 * Required to prevent timing side-channel attacks on the
 * Fujisaki-Okamoto implicit rejection check.
 *
 * @return 1 if equal, 0 otherwise
 */
int sike_constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* SIKE_H */

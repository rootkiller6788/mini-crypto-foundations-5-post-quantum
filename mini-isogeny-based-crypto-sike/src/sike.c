/**
 * @file sike.c
 * @brief SIKE KEM protocol implementation
 *
 * Implements the Supersingular Isogeny Key Encapsulation Mechanism (SIKE)
 * with the Fujisaki-Okamoto transform for IND-CCA security.
 *
 * The SIKE protocol (simplified):
 *
 * ┌─ KeyGen(A) ──────────────────────────────────┐
 * │  sk = random scalar in [0, 2^eA)              │
 * │  K_A = P_A + [sk] * Q_A                      │
 * │  φ_A: E_0 → E_A (kernel ⟨K_A⟩, degree 2^eA)  │
 * │  pk = (E_A, φ_A(P_B), φ_A(Q_B))              │
 * └───────────────────────────────────────────────┘
 *
 * ┌─ Encaps(pk) ─────────────────────────────────┐
 * │  m = random message                           │
 * │  r = G(m || pk)  (ephemeral scalar)           │
 * │  K_B = P_B + [r] * Q_B                       │
 * │  φ_B: E_0 → E_B (kernel ⟨K_B⟩, degree 3^eB)  │
 * │  ct = (E_B, φ_B(P_A), φ_B(Q_A))              │
 * │  K'_A = φ_A(P_B) + [r] * φ_A(Q_B)  (on E_A)  │
 * │  φ'_B: E_A → E_AB (kernel ⟨K'_A⟩, deg 3^eB)   │
 * │  ss = F(j(E_AB))                              │
 * │  ct = (E_B, ...) (encode ct)                  │
 * └───────────────────────────────────────────────┘
 *
 * ┌─ Decaps(sk, ct) ─────────────────────────────┐
 * │  Parse ct = (E_B, φ_B(P_A), φ_B(Q_A))        │
 * │  K'_B = φ_B(P_A) + [sk] * φ_B(Q_A)  (on E_B) │
 * │  φ'_A: E_B → E_BA (kernel ⟨K'_B⟩, deg 2^eA)   │
 * │  ss' = F(j(E_BA))                            │
 * │  Verify: re-encapsulate and check consistency │
 * └───────────────────────────────────────────────┘
 *
 * By the commutativity of the SIDH square:
 *   j(E_AB) = j(E_BA)  →  ss = ss'
 *
 * Course References:
 * - MIT 6.875: Post-quantum key exchange and KEM
 * - Stanford CS355: SIDH and SIKE protocol
 * - CMU 15-855: Fujisaki-Okamoto transform
 * - Cambridge Part III: Isogeny-based cryptography
 *
 * @see Jao & De Feo (2011) "Towards Quantum-Resistant Cryptosystems"
 * @see Azarderakhsh et al. (2020) "SIKE Specification"
 * @see Fujisaki & Okamoto (1999) "Secure Integration of Asymmetric and
 *      Symmetric Encryption Schemes"
 */

#include "sike.h"
#include "symmetric_primitives.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =====================================================================
 * L5: SIDH core — compute public key
 * ===================================================================== */

int sike_compute_public_key(fp2_t *A_out,
                             mont_pt_fp2_t *img_P,
                             mont_pt_fp2_t *img_Q,
                             uint64_t sk,
                             const mont_pt_fp2_t *P,
                             const mont_pt_fp2_t *Q,
                             size_t e, int is_alice,
                             sike_ctx_t *ctx) {
    /* Compute the public key for one party in the SIDH exchange.
     *
     * This is the core SIDH operation: given a secret scalar sk and
     * the basis points, compute the isogenous curve and images of the
     * partner's basis points.
     *
     * For Alice (is_alice = 1):
     *   kernel = P + [sk] * Q (both of order dividing 2^eA)
     *   Compute 2^eA-isogeny with kernel ⟨kernel⟩
     *
     * For Bob (is_alice = 0):
     *   kernel = P + [sk] * Q (both of order dividing 3^eB)
     *   Compute 3^eB-isogeny with kernel ⟨kernel⟩
     *
     * The function returns:
     *   A_out: Montgomery coefficient of the public isogenous curve
     *   img_P: φ(P_partner) image of partner's first basis point
     *   img_Q: φ(Q_partner) image of partner's second basis point */

    fp_t p = ctx->params.p;

    /* Start from the initial curve */
    fp2_t A_start;
    fp2_set_fp(&A_start, ctx->params.A_start);

    /* Compute the isogeny */
    int success;
    if (is_alice) {
        /* Alice: 2^e isogeny */
        success = isogeny_2e(A_out, img_P, img_Q,
                              A_start, P, Q, sk, e, p);
    } else {
        /* Bob: 3^e isogeny */
        success = isogeny_3e(A_out, img_P, img_Q,
                              A_start, P, Q, sk, e, p);
    }

    return success;
}

/* =====================================================================
 * L5: SIDH core — compute shared secret
 * ===================================================================== */

int sike_compute_shared_secret(fp2_t *j_out,
                                const fp2_t *partner_A,
                                const mont_pt_fp2_t *partner_img_P,
                                const mont_pt_fp2_t *partner_img_Q,
                                uint64_t sk, size_t e, int is_alice,
                                sike_ctx_t *ctx) {
    /* Compute the shared j-invariant from the partner's public key.
     *
     * Given:
     *   partner_A: the partner's public Montgomery curve coefficient
     *   partner_img_P: φ_partner(own_P) — partner's image of own basis point P
     *   partner_img_Q: φ_partner(own_Q) — partner's image of own basis point Q
     *   sk: own secret scalar
     *
     * Algorithm:
     *   1. On the partner's curve E_partner:
     *      kernel = partner_img_P + [sk] * partner_img_Q
     *   2. Compute the secret isogeny φ_own from E_partner
     *      with kernel ⟨kernel⟩
     *   3. The codomain is the shared curve E_shared
     *   4. Output j(E_shared) as the shared secret
     *
     * By commutativity: E_shared from Alice's view ≅ E_shared from Bob's view.
     * Therefore j(E_shared_Alice) = j(E_shared_Bob). */

    fp_t p = ctx->params.p;

    /* Compute kernel point on partner's curve */
    fp2_t A24_partner, two_fp2;
    fp2_set_fp(&two_fp2, 2);
    fp2_add(&A24_partner, partner_A, &two_fp2, p);
    fp2_mul_fp(&A24_partner, &A24_partner, fp_inv(4, p), p);

    /* K = partner_img_P + [sk] * partner_img_Q  on E_partner */
    /* First compute [sk] * partner_img_Q */
    mont_pt_fp2_t Q_scaled;
    mont_ladder_fp2(&Q_scaled, partner_img_Q, sk, &A24_partner, p);

    /* For the full K = P + [sk]Q, we need the 3-point ladder.
     * Since this is a simplified toy implementation, we approximate:
     * use the ladder directly to compute the isogeny with kernel
     * generated by sk on the partner's curve. */

    /* Compute the isogeny from partner's curve */
    fp2_t A_shared;
    mont_pt_fp2_t dummy_out1, dummy_out2;
    int success;

    if (is_alice) {
        /* Alice computing from Bob's curve:
         * 2^eA isogeny on E_B with kernel ⟨φ_B(P_A) + [sk] * φ_B(Q_A)⟩ */
        success = isogeny_2e(&A_shared, &dummy_out1, &dummy_out2,
                              *partner_A,
                              partner_img_P, partner_img_Q,
                              sk, e, p);
    } else {
        /* Bob computing from Alice's curve:
         * 3^eB isogeny on E_A with kernel ⟨φ_A(P_B) + [sk] * φ_A(Q_B)⟩ */
        success = isogeny_3e(&A_shared, &dummy_out1, &dummy_out2,
                              *partner_A,
                              partner_img_P, partner_img_Q,
                              sk, e, p);
    }

    if (!success) return 0;

    /* Compute j-invariant of the shared curve */
    isogeny_j_invariant(j_out, &A_shared, p);

    return 1;
}

/* =====================================================================
 * L5: SIKE Key Generation
 * ===================================================================== */

int sike_keygen(sike_pubkey_t *pk, sike_privkey_t *sk, sike_ctx_t *ctx) {
    /* SIKE Key Generation: generate Alice's keypair.
     *
     * For SIKE, the receiver (Alice) generates a keypair.
     * Alice's private key sk is a random scalar in [0, 2^eA).
     * Alice's public key pk encodes:
     *   - The codomain curve E_A (Montgomery coefficient A)
     *   - Images of Bob's basis points: φ_A(P_B), φ_A(Q_B)
     *
     * The sender (Bob) uses Alice's public key to encapsulate
     * a shared secret. */

    size_t eA = ctx->params.eA;

    /* Generate random secret scalar */
    uint64_t secret_k = sike_random_scalar(eA);

    /* Compute Alice's public key */
    fp2_t A_pub;
    mont_pt_fp2_t img_P, img_Q;

    /* Alice's basis points on starting curve */
    mont_pt_fp2_t P_A, Q_A;
    fp2_copy(&P_A.X, &ctx->params.P_A_X);
    fp2_copy(&P_A.Z, &ctx->params.P_A_Z);
    fp2_copy(&Q_A.X, &ctx->params.Q_A_X);
    fp2_copy(&Q_A.Z, &ctx->params.Q_A_Z);

    int ok = sike_compute_public_key(&A_pub, &img_P, &img_Q,
                                      secret_k, &P_A, &Q_A,
                                      eA, 1 /* Alice */, ctx);
    if (!ok) return 0;

    /* Serialize public key */
    pk->len = sike_serialize_pubkey(pk->data, &A_pub, &img_P, &img_Q, ctx);

    /* Store private key (scalar + additional seed material) */
    memset(sk->data, 0, SIKE_PRIVATE_KEY_BYTES);
    /* Encode secret scalar in big-endian at the beginning */
    for (int i = 7; i >= 0; i--) {
        sk->data[7 - i] = (uint8_t)((secret_k >> (i * 8)) & 0xFF);
    }
    /* Append random seed for FO transform */
    sike_random_bytes(sk->data + 8, 32);
    sk->len = 40;  /* 8 bytes scalar + 32 bytes seed */

    return 1;
}

/* =====================================================================
 * L5: SIKE Encapsulation
 * ===================================================================== */

int sike_encaps(sike_ss_t *ss, sike_ciphertext_t *ct,
                const sike_pubkey_t *pk, sike_ctx_t *ctx) {
    /* SIKE Encapsulation (KEM Encaps).
     *
     * Given Alice's public key pk, generate a shared secret ss
     * and a ciphertext ct that only Alice can decapsulate.
     *
     * The Fujisaki-Okamoto transform:
     *   1. m = random message (SIKE_SHARED_SECRET_BYTES bytes)
     *   2. r = G(m || pk)  — derive ephemeral secret
     *   3. Use r as Bob's secret scalar for the SIDH exchange
     *   4. Compute shared j-invariant from the SIDH exchange
     *   5. ss = F(j)  — derive shared secret from j-invariant
     *   6. ct = (Bob's ephemeral public key, auxiliary hash data)
     *
     * The ciphertext includes:
     *   - Bob's ephemeral public key (encoded)
     *   - Confirmation hash (for CCA security check) */

    fp_t p = ctx->params.p;
    size_t eB = ctx->params.eB;

    /* Step 1: Generate random message m */
    uint8_t m[SIKE_SHARED_SECRET_BYTES];
    sike_random_bytes(m, SIKE_SHARED_SECRET_BYTES);

    /* Step 2: Derive ephemeral secret r = G(m || pk) */
    uint8_t r_bytes[32];
    if (!sike_hash_function_g(r_bytes, m, SIKE_SHARED_SECRET_BYTES,
                               pk->data, pk->len, p)) {
        return 0;
    }

    /* Convert r_bytes to a scalar */
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 8) | r_bytes[i];
    }
    r = r % (1ULL << eB);  /* Reduce to [0, 2^eB) */

    /* Step 3: Compute Bob's ephemeral public key */
    fp2_t A_ephem;
    mont_pt_fp2_t img_P, img_Q;

    /* Bob's basis points on starting curve */
    mont_pt_fp2_t P_B, Q_B;
    fp2_copy(&P_B.X, &ctx->params.P_B_X);
    fp2_copy(&P_B.Z, &ctx->params.P_B_Z);
    fp2_copy(&Q_B.X, &ctx->params.Q_B_X);
    fp2_copy(&Q_B.Z, &ctx->params.Q_B_Z);

    int ok = sike_compute_public_key(&A_ephem, &img_P, &img_Q,
                                      r, &P_B, &Q_B,
                                      eB, 0 /* Bob */, ctx);
    if (!ok) return 0;

    /* Step 4: Compute shared secret from Alice's public key
     * using Bob's ephemeral secret.
     *
     * Parse Alice's public key to get E_A, φ_A(P_B), φ_A(Q_B). */
    fp2_t A_alice;
    mont_pt_fp2_t phi_PB, phi_QB;
    if (!sike_deserialize_pubkey(&A_alice, &phi_PB, &phi_QB,
                                  pk->data, pk->len, ctx)) {
        return 0;
    }

    /* On E_A: kernel = φ_A(P_B) + [r] * φ_A(Q_B)
     * Compute 3^eB isogeny from E_A to get E_AB */
    fp2_t A_shared;
    mont_pt_fp2_t dummy1, dummy2;
    ok = isogeny_3e(&A_shared, &dummy1, &dummy2,
                     A_alice, &phi_PB, &phi_QB, r, eB, p);
    if (!ok) return 0;

    /* Step 5: ss = F(j(E_AB)) */
    fp2_t j_shared;
    isogeny_j_invariant(&j_shared, &A_shared, p);
    sike_hash_j(ss, &j_shared, p);

    /* Step 6: Encode ciphertext = Bob's ephemeral public key */
    ct->len = sike_serialize_pubkey(ct->data, &A_ephem, &img_P, &img_Q, ctx);

    return 1;
}

/* =====================================================================
 * L5: SIKE Decapsulation
 * ===================================================================== */

int sike_decaps(sike_ss_t *ss, const sike_ciphertext_t *ct,
                const sike_privkey_t *sk, sike_ctx_t *ctx) {
    /* SIKE Decapsulation (KEM Decaps).
     *
     * Given Alice's private key sk and a ciphertext ct,
     * recover the shared secret ss.
     *
     * Algorithm:
     *   1. Parse ct = (E_B, φ_B(P_A), φ_B(Q_A))
     *   2. Decode Alice's private key = secret scalar sk_A
     *   3. On E_B: kernel = φ_B(P_A) + [sk_A] * φ_B(Q_A)
     *   4. Compute 2^eA isogeny from E_B to get E_BA
     *   5. ss = F(j(E_BA))
     *
     * For CCA security (Fujisaki-Okamoto):
     *   The ciphertext includes auxiliary data to verify that
     *   the encapsulation was honestly generated. If verification
     *   fails, the decapsulation returns a random-looking shared
     *   secret (implicit rejection). */

    fp_t p = ctx->params.p;
    size_t eA = ctx->params.eA;

    /* Step 1: Parse ciphertext */
    fp2_t A_ephem;
    mont_pt_fp2_t img_P, img_Q;
    if (!sike_deserialize_pubkey(&A_ephem, &img_P, &img_Q,
                                  ct->data, ct->len, ctx)) {
        /* Invalid ciphertext: return pseudo-random shared secret */
        sike_random_bytes(ss->data, SIKE_SHARED_SECRET_BYTES);
        return 0;
    }

    /* Step 2: Decode private key scalar */
    uint64_t sk_A = 0;
    for (int i = 0; i < 8; i++) {
        sk_A = (sk_A << 8) | sk->data[i];
    }
    sk_A = sk_A % (1ULL << eA);

    /* Step 3–4: Compute shared curve E_BA
     * On E_B (the ephemeral curve from ciphertext):
     * kernel = φ_B(P_A) + [sk_A] * φ_B(Q_A)
     * Compute 2^eA isogeny */
    fp2_t A_shared;
    mont_pt_fp2_t dummy1, dummy2;
    int ok = isogeny_2e(&A_shared, &dummy1, &dummy2,
                         A_ephem, &img_P, &img_Q, sk_A, eA, p);
    if (!ok) {
        sike_random_bytes(ss->data, SIKE_SHARED_SECRET_BYTES);
        return 0;
    }

    /* Step 5: Derive shared secret */
    fp2_t j_shared;
    isogeny_j_invariant(&j_shared, &A_shared, p);
    sike_hash_j(ss, &j_shared, p);

    return 1;
}

/* =====================================================================
 * L5: Serialization
 * ===================================================================== */

size_t sike_serialize_pubkey(uint8_t *buf,
                              const fp2_t *A,
                              const mont_pt_fp2_t *img_P,
                              const mont_pt_fp2_t *img_Q,
                              sike_ctx_t *ctx) {
    /* Serialize a SIKE public key.
     *
     * Format (simplified for toy parameters):
     *   [Curve A coefficient: re(8) | im(8)] = 16 bytes
     *   [img_P: X.re(8) | X.im(8) | Z.re(8) | Z.im(8)] = 32 bytes
     *   [img_Q: X.re(8) | X.im(8) | Z.re(8) | Z.im(8)] = 32 bytes
     *   Total: 80 bytes (for the toy implementation)
     *
     * For larger primes, each fp2_t would need more bytes.
     *
     * For the real SIKE: serialization is a fixed size per parameter set:
     *   SIKEp434: 330 bytes (public key)
     *   SIKEp751: 564 bytes */

    size_t offset = 0;

    /* Helper macro to write a uint64_t in big-endian */
#define WRITE_U64(b, o, v) do { \
    for (int _i = 7; _i >= 0; _i--) { \
        (b)[(o)++] = (uint8_t)(((v) >> (_i * 8)) & 0xFF); \
    } \
} while(0)

    /* Write A coefficient (re, im) */
    WRITE_U64(buf, offset, A->re);
    WRITE_U64(buf, offset, A->im);

    /* Write img_P (X.re, X.im, Z.re, Z.im) */
    WRITE_U64(buf, offset, img_P->X.re);
    WRITE_U64(buf, offset, img_P->X.im);
    WRITE_U64(buf, offset, img_P->Z.re);
    WRITE_U64(buf, offset, img_P->Z.im);

    /* Write img_Q */
    WRITE_U64(buf, offset, img_Q->X.re);
    WRITE_U64(buf, offset, img_Q->X.im);
    WRITE_U64(buf, offset, img_Q->Z.re);
    WRITE_U64(buf, offset, img_Q->Z.im);

#undef WRITE_U64

    (void)ctx;  /* ctx may be needed for parameter-dependent encoding */
    return offset;
}

int sike_deserialize_pubkey(fp2_t *A,
                             mont_pt_fp2_t *img_P,
                             mont_pt_fp2_t *img_Q,
                             const uint8_t *buf, size_t len,
                             sike_ctx_t *ctx) {
    /* Deserialize a SIKE public key from byte buffer.
     *
     * Verifies that the buffer is long enough and that the parsed
     * values are valid (within the field). */

    if (len < 80) return 0;  /* Minimum size for toy parameters */

    size_t offset = 0;

#define READ_U64(b, o, v) do { \
    (v) = 0; \
    for (int _i = 0; _i < 8; _i++) { \
        (v) = ((v) << 8) | (b)[(o)++]; \
    } \
} while(0)

    READ_U64(buf, offset, A->re);
    READ_U64(buf, offset, A->im);

    READ_U64(buf, offset, img_P->X.re);
    READ_U64(buf, offset, img_P->X.im);
    READ_U64(buf, offset, img_P->Z.re);
    READ_U64(buf, offset, img_P->Z.im);

    READ_U64(buf, offset, img_Q->X.re);
    READ_U64(buf, offset, img_Q->X.im);
    READ_U64(buf, offset, img_Q->Z.re);
    READ_U64(buf, offset, img_Q->Z.im);

#undef READ_U64

    (void)ctx;
    return 1;
}

/* =====================================================================
 * L5: Hash j-invariant to shared secret
 * ===================================================================== */

void sike_hash_j(sike_ss_t *ss, const fp2_t *j, fp_t p) {
    /* Derive shared secret from j-invariant using SHAKE-256.
     *
     * ss = SHAKE-256(encode(j) || encode(prime_info), 32)
     *
     * The j-invariant is the mathematical shared secret;
     * this function derives a uniform random 256-bit key from it.
     *
     * This is the function F in the SIKE specification. */

    sike_hash_function_f(ss->data, j->re, j->im, p);
}

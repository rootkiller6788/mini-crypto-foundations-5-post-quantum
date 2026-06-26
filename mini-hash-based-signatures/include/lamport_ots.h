/*
 * lamport_ots.h — Lamport One-Time Signature Scheme
 *
 * L1 Definition:
 *   The Lamport OTS is the first hash-based signature scheme, published
 *   by Leslie Lamport in 1979. It constructs a one-time signature from
 *   any one-way function (instantiated here with SHA-256).
 *
 * L2 Core Concepts:
 *   - One-way function: F(x) such that given F(x), finding x is infeasible
 *   - One-time: Each key pair can sign exactly ONE message securely
 *   - EU-CMA security: Existentially Unforgeable under Chosen Message Attack
 *
 * L3 Mathematical Structures:
 *   KeyGen: For i in {0..n-1}, b in {0,1}:
 *     sk[i][b] <-$ {0,1}^256
 *     pk[i][b] = H(sk[i][b])
 *   Sign: sigma[i] = sk[i][m[i]]
 *   Verify: H(sigma[i]) == pk[i][m[i]]
 *
 * L4 Fundamental Law:
 *   Theorem (Lamport 1979): If H is one-way, Lamport OTS is EU-CMA secure
 *   for a single signing query. Post-quantum: n/2-bit security via Grover.
 *
 * Reference:
 *   Lamport, L. (1979). "Constructing Digital Signatures from a One-Way Function"
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#ifndef LAMPORT_OTS_H
#define LAMPORT_OTS_H

#include "hbs_common.h"

#define LAMPORT_N_SECRETS  (2 * HBS_N_BITS)   /* 512 */
#define LAMPORT_N_SIG      (HBS_N_BITS)        /* 256 */

typedef struct {
    uint8_t data[LAMPORT_N_SECRETS][HBS_N];
} lamport_sk_t;

typedef struct {
    uint8_t data[LAMPORT_N_SECRETS][HBS_N];
} lamport_pk_t;

typedef struct {
    uint8_t data[LAMPORT_N_SIG][HBS_N];
} lamport_sig_t;

/**
 * lamport_keygen — Generate a Lamport key pair (sk, pk).
 * 512 random 32-byte secret values, pk[i][b] = SHA-256(sk[i][b]).
 */
void lamport_keygen(lamport_sk_t *sk, lamport_pk_t *pk);

/**
 * lamport_sign — Sign a 256-bit message digest.
 * WARNING: Signing two different messages with the same key
 * COMPROMISES security. The key may only be used ONCE.
 */
void lamport_sign(lamport_sig_t *sig, const lamport_sk_t *sk,
                  const uint8_t msg[HBS_N]);

/**
 * lamport_verify — Verify a Lamport signature.
 * Checks SHA-256(sigma[i]) == pk[i][msg_bit_i] for all i.
 * Returns 1 if valid, 0 otherwise.
 */
int lamport_verify(const lamport_sig_t *sig, const lamport_pk_t *pk,
                   const uint8_t msg[HBS_N]);

/**
 * lamport_sign_message — Sign arbitrary-length message.
 * digest = SHA-256(message), then sign the digest.
 */
void lamport_sign_message(lamport_sig_t *sig, const lamport_sk_t *sk,
                          const uint8_t *msg, size_t msg_len);

/**
 * lamport_verify_message — Verify signature on arbitrary message.
 */
int lamport_verify_message(const lamport_sig_t *sig, const lamport_pk_t *pk,
                           const uint8_t *msg, size_t msg_len);

#endif /* LAMPORT_OTS_H */

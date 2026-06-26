/*
 * lamport_ots.c - Lamport One-Time Signature Implementation
 *
 * L1 Definition: The first hash-based signature scheme (Lamport 1979).
 * Security relies on the one-wayness of SHA-256.
 *
 * L2 Core Concepts:
 *   - One-way function: Given y = H(x), finding x is infeasible.
 *   - One-time security: Each key pair used exactly once.
 *   - Two-time-signing attack: Two signatures on different messages
 *     reveal both preimages for some bits, enabling universal forgery.
 *
 * L3 Mathematical Structures:
 *   KeyGen: For i in 0..255, b in {0,1}:
 *     sk[i][b] <- random 256-bit value
 *     pk[i][b] = H(sk[i][b])
 *   Sign(m): sigma[i] = sk[i][m_bit_i]
 *   Verify(m, sigma, pk): Check H(sigma[i]) == pk[i][m_bit_i]
 *
 * L4 Fundamental Law:
 *   Theorem (Lamport 1979): If H is one-way, Lamport OTS is
 *   EU-CMA secure for a single signing query.
 *   Post-quantum: 128-bit security (Grover reduces 256-bit
 *   preimage search to 2^128).
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#include "../include/lamport_ots.h"
#include "../include/hbs_common.h"
#include <stdlib.h>
#include <string.h>

/*
 * Deterministic PRNG based on SplitMix64 (Steele, Vigna 2014).
 *
 * Knowledge point: A fast, statistically good PRNG suitable for
 * deterministic testing. Uses a Weyl sequence as perturbation.
 * State = 64-bit. Period = 2^64.
 *
 * For production: Use OS CSPRNG (BCryptGenRandom on Windows,
 * getrandom() on Linux). This PRNG is for reproducible tests only.
 */
static uint64_t prng_state64 = 0x9e3779b97f4a7c15ULL;

static uint64_t prng_next64(void) {
    uint64_t z = prng_state64;
    prng_state64 += 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void prng_bytes(uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t val = prng_next64();
        buf[i+0] = (uint8_t)(val);
        buf[i+1] = (uint8_t)(val >> 8);
        buf[i+2] = (uint8_t)(val >> 16);
        buf[i+3] = (uint8_t)(val >> 24);
        buf[i+4] = (uint8_t)(val >> 32);
        buf[i+5] = (uint8_t)(val >> 40);
        buf[i+6] = (uint8_t)(val >> 48);
        buf[i+7] = (uint8_t)(val >> 56);
        i += 8;
    }
    if (i < len) {
        uint64_t val = prng_next64();
        while (i < len) {
            buf[i++] = (uint8_t)(val);
            val >>= 8;
        }
    }
}

/*
 * lamport_keygen - Generate a Lamport key pair.
 *
 * Generates 512 random 32-byte secrets, then hashes each to
 * produce the public key. Total secret key size: 16 KB.
 * Total public key size: 16 KB.
 *
 * Key generation is deterministic (seeded PRNG) for reproducibility.
 * In production, seed the PRNG from OS entropy.
 *
 * Complexity: O(n * H_cost) where n = 512 secrets.
 */
void lamport_keygen(lamport_sk_t *sk, lamport_pk_t *pk) {
    int i, b;
    for (i = 0; i < LAMPORT_N_SIG; i++) {
        for (b = 0; b < 2; b++) {
            int idx = i * 2 + b;
            prng_bytes(sk->data[idx], HBS_N);
            hbs_sha256(pk->data[idx], sk->data[idx], HBS_N);
        }
    }
}

/*
 * lamport_sign - Sign a 256-bit message digest.
 *
 * For each of the 256 bits of the message, reveal either
 * sk[i][0] (if message bit is 0) or sk[i][1] (if bit is 1).
 *
 * WARNING: Signing two different messages with the same key
 * is FATAL to security. An attacker who observes signatures
 * on m1 and m2 can forge a signature on ANY message m3
 * by picking the appropriate revealed preimages.
 *
 * Complexity: O(n) copy operations.
 */
void lamport_sign(lamport_sig_t *sig, const lamport_sk_t *sk,
                  const uint8_t msg[HBS_N]) {
    int i;
    for (i = 0; i < LAMPORT_N_SIG; i++) {
        int byte_idx = i / 8;
        int bit_idx = 7 - (i % 8);
        int bit = (msg[byte_idx] >> bit_idx) & 1;
        int sk_idx = i * 2 + bit;
        memcpy(sig->data[i], sk->data[sk_idx], HBS_N);
    }
}

/*
 * lamport_verify - Verify a Lamport signature.
 *
 * For each bit position i:
 *   Get the message bit m[i]
 *   Hash the revealed signature element: H(sigma[i])
 *   Compare with the expected public key element pk[i][m[i]]
 *
 * All comparisons use constant-time comparison (hbs_ct_compare)
 * to prevent timing side-channel attacks.
 *
 * Complexity: O(n * H_cost) hash computations.
 */
int lamport_verify(const lamport_sig_t *sig, const lamport_pk_t *pk,
                   const uint8_t msg[HBS_N]) {
    int i;
    for (i = 0; i < LAMPORT_N_SIG; i++) {
        int byte_idx = i / 8;
        int bit_idx = 7 - (i % 8);
        int bit = (msg[byte_idx] >> bit_idx) & 1;
        int pk_idx = i * 2 + bit;
        uint8_t computed[HBS_N];
        hbs_sha256(computed, sig->data[i], HBS_N);
        if (hbs_ct_compare(computed, pk->data[pk_idx], HBS_N)) {
            return 0;
        }
    }
    return 1;
}

/*
 * lamport_sign_message - Sign arbitrary message via hash-then-sign.
 *
 * Knowledge point: The "hash-then-sign" paradigm (Bellare & Rogaway
 * 1996). Instead of signing the raw message (which would require
 * message m to be exactly 256 bits), we first hash the message with
 * a collision-resistant hash, then sign the digest.
 *
 * This provides:
 *   1. Fixed input length for the signing algorithm
 *   2. Collision resistance: attacker cannot find m1 != m2 with
 *      same digest (assuming collision-resistant hash)
 *   3. Domain separation from the raw signing operation
 *
 * Reference: Bellare & Rogaway (1996), "The Exact Security of
 * Digital Signatures - How to Sign with RSA and Rabin", EUROCRYPT.
 */
void lamport_sign_message(lamport_sig_t *sig, const lamport_sk_t *sk,
                          const uint8_t *msg, size_t msg_len) {
    uint8_t digest[HBS_N];
    hbs_sha256(digest, msg, msg_len);
    lamport_sign(sig, sk, digest);
}

int lamport_verify_message(const lamport_sig_t *sig, const lamport_pk_t *pk,
                           const uint8_t *msg, size_t msg_len) {
    uint8_t digest[HBS_N];
    hbs_sha256(digest, msg, msg_len);
    return lamport_verify(sig, pk, digest);
}
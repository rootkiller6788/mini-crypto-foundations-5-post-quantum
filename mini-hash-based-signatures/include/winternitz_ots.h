/*
 * winternitz_ots.h — Winternitz One-Time Signature (WOTS+)
 *
 * L1 Definition:
 *   Winternitz OTS improves on Lamport by signing log2(w) bits at a time
 *   using hash chains of length w-1. WOTS+ (Hülsing 2013) adds
 *   XOR-with-randomization-mask for tighter security reduction.
 *
 * L2 Core Concepts:
 *   - Hash chain: c^0(x) = x, c^{k+1}(x) = H(c^k(x))
 *   - Winternitz parameter w: tradeoff between size and computation
 *   - WOTS+ bitmask: c^k(x, r) = H((c^{k-1} xor r_k) || r)
 *     Provides multi-target second-preimage resistance
 *   - Signing: chains of length determined by base-w digits of message
 *
 * L3 Mathematical Structures:
 *   KeyGen:
 *     For i in {0..L-1}: sk[i] <-$ {0,1}^n
 *     pk[i] = c^{w-1}(sk[i])  (iterate hash w-1 times)
 *   Sign(m):   Compute base-w digest d = (d_1, ..., d_L)
 *     sigma[i] = c^{d_i}(sk[i])
 *   Verify:
 *     Check c^{w-1-d_i}(sigma[i]) == pk[i] for all i
 *
 * L4 Fundamental Law:
 *   Security reduction to second-preimage resistance of H.
 *   Theorem: WOTS+ is EU-CMA secure if H is a second-preimage resistant
 *   undetectable function family.
 *
 * Reference:
 *   Hülsing, A. (2013). "W-OTS+ — Shorter Signatures for Hash-Based
 *   Signature Schemes." AFRICACRYPT 2013.
 *   RFC 8391 §5: WOTS+ specification for XMSS.
 *
 * Courses: MIT 6.875, Princeton COS 551, ETH 263-4660
 */

#ifndef WINTERNITZ_OTS_H
#define WINTERNITZ_OTS_H

#include "hbs_common.h"

/* WOTS+ parameters (n = 256 bits, w = 16) */
#define WOTS_PLUS_L     67     /* chains: 64 + 3 checksum */
#define WOTS_PLUS_L1    64     /* message length in base-w */
#define WOTS_PLUS_L2    3      /* checksum length in base-w */
#define WOTS_PLUS_W     16
#define WOTS_PLUS_WM1   15     /* w - 1 = max chain length */

/* Randomization masks for WOTS+: r_i for each chain iteration */
typedef struct {
    uint8_t data[WOTS_PLUS_L][WOTS_PLUS_WM1][HBS_N];
} wots_plus_rmask_t;

typedef struct {
    uint8_t data[WOTS_PLUS_L][HBS_N];
} wots_plus_sk_t;

typedef struct {
    uint8_t data[WOTS_PLUS_L][HBS_N];
} wots_plus_pk_t;

typedef struct {
    uint8_t data[WOTS_PLUS_L][HBS_N];
    uint8_t chain_lengths[WOTS_PLUS_L];
} wots_plus_sig_t;

/**
 * wots_plus_chain — Compute one WOTS+ hash chain step.
 *
 * c^k(x, masks) := H( (c^{k-1} XOR r_{k-1}) || addr_bytes )
 *
 * @param out        output of chain step (HBS_N bytes)
 * @param x          input value
 * @param mask       randomization mask for this chain position
 * @param addr       address (for domain separation)
 * @param step       current step index (0..w-2)
 */
void wots_plus_chain_step(uint8_t out[HBS_N], const uint8_t x[HBS_N],
                          const uint8_t mask[HBS_N],
                          const hbs_address_t *addr, int step);

/**
 * wots_plus_full_chain — Compute full hash chain of given length.
 *
 * c^len(x, masks, addr)
 */
void wots_plus_full_chain(uint8_t out[HBS_N],
                          const uint8_t x[HBS_N],
                          const uint8_t masks[][HBS_N],
                          const hbs_address_t *addr,
                          int chain_len);

/**
 * wots_plus_keygen — Generate WOTS+ key pair.
 *
 * For each chain i (0..L-1):
 *   1. sk[i] = PRF(seed, address_i)
 *   2. pk[i] = c^{w-1}(sk[i])  (full chain)
 *   3. Generate randomization masks r_i[0..w-2]
 *
 * @param sk     output secret key
 * @param pk     output public key
 * @param rmasks output randomization masks
 * @param seed   master seed for key derivation
 * @param addr   base address for this WOTS+ instance
 */
void wots_plus_keygen(wots_plus_sk_t *sk, wots_plus_pk_t *pk,
                      wots_plus_rmask_t *rmasks,
                      const hbs_seed_t *seed,
                      const hbs_address_t *addr);

/**
 * wots_plus_sign — Sign a message using WOTS+.
 *
 * 1. Compute message digest: D = H_msg(msg)
 * 2. Convert D to base-w: d[0..L1-1]
 * 3. Compute checksum: C = sum(w-1 - d[i])
 * 4. Convert C to base-w: d[L1..L-1]
 * 5. sigma[i] = c^{d[i]}(sk[i])
 *
 * @param sig   output signature
 * @param sk    secret key
 * @param rmasks randomization masks
 * @param addr  WOTS+ address
 * @param msg   message to sign
 * @param len   message length
 */
void wots_plus_sign(wots_plus_sig_t *sig,
                    const wots_plus_sk_t *sk,
                    const wots_plus_rmask_t *rmasks,
                    const hbs_address_t *addr,
                    const uint8_t *msg, size_t len);

/**
 * wots_plus_verify — Verify WOTS+ signature.
 *
 * For each chain i:
 *   1. Compute remaining chain: c^{w-1-d[i]}(sigma[i])
 *   2. Check equality with pk[i]
 *
 * @param sig    signature
 * @param pk     public key
 * @param rmasks randomization masks
 * @param addr   WOTS+ address
 * @param msg    message
 * @param len    message length
 * @return 1 if valid, 0 otherwise
 */
int wots_plus_verify(const wots_plus_sig_t *sig,
                     const wots_plus_pk_t *pk,
                     const wots_plus_rmask_t *rmasks,
                     const hbs_address_t *addr,
                     const uint8_t *msg, size_t len);

/**
 * wots_plus_pk_from_sig — Recover public key from signature.
 *
 * Given signature sigma (chain values at positions d[i]),
 * compute pk'[i] = c^{w-1-d[i]}(sigma[i]).
 * If pk' == pk, signature is valid.
 *
 * Used in XMSS/SPHINCS+ for efficient tree construction.
 */
void wots_plus_pk_from_sig(uint8_t pk[HBS_N],
                           const wots_plus_sig_t *sig,
                           const wots_plus_rmask_t *rmasks,
                           const hbs_address_t *addr,
                           const uint8_t *msg, size_t len);

#endif /* WINTERNITZ_OTS_H */

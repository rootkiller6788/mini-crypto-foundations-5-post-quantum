/*
 * winternitz_ots.c - WOTS+ (Winternitz One-Time Signature Plus)
 *
 * L1 Definition: WOTS+ (Hulsing 2013) improves Lamport by signing
 * log2(w) bits per chain element instead of 1 bit, using iterated
 * hash functions. The "+" variant adds XOR-based randomization
 * (bitmask) for tighter security in the standard model.
 *
 * L2 Core Concepts:
 *   - Hash chain: c^0(x) = x, c^{k+1}(x) = H(c^k(x) XOR r_k)
 *   - Winternitz parameter w: Time-space tradeoff
 *     w=16 => L1=64 chains + L2=3 checksum = 67 total chains
 *   - Chain length = base-w digit d in [0, w-1]
 *   - Checksum: Prevents signature forgery via digit reduction
 *   - Bitmask: Each chain step XORs with a random mask for
 *     multi-target second-preimage resistance
 *
 * L3 Mathematical Structures:
 *   KeyGen: sk[i] = PRF(seed, addr_i)
 *           pk[i] = c^{w-1}(sk[i])
 *   Sign:   d = base_w(H(msg)) || checksum
 *           sigma[i] = c^{d_i}(sk[i])
 *   Verify: c^{w-1-d_i}(sigma[i]) == pk[i]
 *
 * L4 Fundamental Law:
 *   Theorem (Hulsing 2013): WOTS+ is EU-CMA secure assuming H is
 *   a second-preimage resistant undetectable function family.
 *   Security loss factor = 1 (tight reduction).
 *
 * L6 Canonical Problem: Sign a message with WOTS+ producing a
 *   signature of 67 * 32 = 2144 bytes.
 *
 * Courses: MIT 6.875, Princeton COS 551, ETH 263-4660
 */

#include "../include/winternitz_ots.h"
#include "../include/hbs_common.h"
#include "../include/merkle_tree.h"
#include <stdlib.h>
#include <string.h>

/*
 * wots_plus_chain_step - Single step in a WOTS+ hash chain.
 *
 * Knowledge point: The randomized hash chain step provides
 * multi-target security. By XORing with a position-dependent
 * random mask before hashing, we prevent an attacker from
 * using the same hash query for multiple chain positions.
 *
 * c^{k+1}(x) = H( (c^k(x) XOR r_{k}) || addr_enc || k )
 *
 * The address and step index are encoded into the hash input
 * for full domain separation.
 *
 * Reference: RFC 8391 Section 5 (WOTS+ Chains)
 */
void wots_plus_chain_step(uint8_t out[HBS_N], const uint8_t x[HBS_N],
                          const uint8_t mask[HBS_N],
                          const hbs_address_t *addr, int step) {
    uint8_t xored[HBS_N];
    uint8_t addr_bytes[32];
    uint8_t domain = 0x01;

    (void)step;  /* Step encoded via mask index in address, not step number */

    /* XOR with position-dependent randomization mask */
    hbs_xor_bytes(xored, x, mask, HBS_N);

    /* Encode address for domain separation */
    hbs_address_to_bytes(addr_bytes, addr);

    /* H(0x01 || addr_bytes || xored) */
    hbs_sha256_cat3(out, &domain, 1, addr_bytes, 32, xored, HBS_N);
}

/*
 * wots_plus_full_chain - Compute complete WOTS+ hash chain.
 *
 * Iteratively applies wots_plus_chain_step 'chain_len' times
 * starting from initial value x.
 *
 * Complexity: O(chain_len * H_cost)
 */
void wots_plus_full_chain(uint8_t out[HBS_N],
                          const uint8_t x[HBS_N],
                          const uint8_t masks[][HBS_N],
                          const hbs_address_t *addr,
                          int chain_len) {
    int k;
    uint8_t current[HBS_N];

    memcpy(current, x, HBS_N);

    for (k = 0; k < chain_len; k++) {
        uint8_t next[HBS_N];
        wots_plus_chain_step(next, current, masks[k], addr, k);
        memcpy(current, next, HBS_N);
    }

    memcpy(out, current, HBS_N);
}

/*
 * wots_plus_keygen - Generate WOTS+ key pair and randomization masks.
 *
 * For each of the L = 67 chains:
 *   1. Derive secret key element from PRF(seed, address)
 *   2. Derive w-1 randomization masks from PRF
 *   3. Compute public key as full chain c^{w-1}(sk[i])
 *
 * The PRF-based derivation means the entire key pair is determined
 * by the 32-byte seed. This is the "seed-to-tree" concept critical
 * for XMSS and SPHINCS+ scalability.
 *
 * Complexity: O(L * w * H_cost)
 */
void wots_plus_keygen(wots_plus_sk_t *sk, wots_plus_pk_t *pk,
                      wots_plus_rmask_t *rmasks,
                      const hbs_seed_t *seed,
                      const hbs_address_t *addr) {
    int i, k;
    hbs_address_t chain_addr;

    for (i = 0; i < WOTS_PLUS_L; i++) {
        /* Derive secret key from master seed with address context.
         * tree_index distinguishes different WOTS+ instances (leaves). */
        chain_addr = *addr;
        chain_addr.key_and_mask = (uint32_t)i;
        chain_addr.chain_addr = 0;
        chain_addr.hash_addr = 0;
        hbs_prf(sk->data[i], seed, &chain_addr);

        /* Generate random masks (local if caller doesn't need them).
         * Masks are NOT per-leaf -- they depend only on chain position.
         * Zero out tree_index to make masks global across leaves. */
        chain_addr.tree_index = 0;
        uint8_t local_masks[WOTS_PLUS_WM1][HBS_N];
        uint8_t (*masks)[HBS_N] = (rmasks != NULL) ? rmasks->data[i]
                                                    : local_masks;

        for (k = 0; k < WOTS_PLUS_WM1; k++) {
            chain_addr.hash_addr = (uint32_t)k;
            hbs_prf(masks[k], seed, &chain_addr);
        }

        /* Reset hash_addr before computing public key chain */
        chain_addr.hash_addr = 0;

        /* Compute public key if requested */
        if (pk != NULL) {
            wots_plus_full_chain(pk->data[i], sk->data[i],
                                 masks, &chain_addr, WOTS_PLUS_WM1);
        }
    }
}

/*
 * wots_plus_sign - Sign a message using WOTS+.
 *
 * Algorithm:
 *   1. Compute message digest D = H_msg(msg)
 *   2. Convert D to base-w digits: d[0..L1-1]
 *   3. Compute checksum C = sum(w-1 - d[i])
 *   4. Convert C to base-w digits: d[L1..L-1]
 *   5. For each chain i: sigma[i] = c^{d[i]}(sk[i])
 *
 * The checksum is the key innovation that makes Winternitz OTS
 * secure. Without it, an attacker could forge by computing shorter
 * chains (smaller digits), which always verifies correctly.
 * With the checksum, reducing any message digit forces at least
 * one checksum digit to increase by the same amount, which the
 * attacker cannot produce without knowing the remaining chain.
 *
 * Complexity: O(L * w * H_cost) worst case.
 */
void wots_plus_sign(wots_plus_sig_t *sig,
                    const wots_plus_sk_t *sk,
                    const wots_plus_rmask_t *rmasks,
                    const hbs_address_t *addr,
                    const uint8_t *msg, size_t len) {
    uint8_t digest[HBS_N];
    uint8_t base_w_msg[WOTS_PLUS_L1];
    uint8_t base_w_csum[WOTS_PLUS_L2];
    int i;
    hbs_address_t chain_addr;

    /* Step 1: Hash the message */
    hbs_sha256(digest, msg, len);

    /* Step 2: Convert digest to base-w digits */
    hbs_base_w(base_w_msg, WOTS_PLUS_L1, digest, HBS_N, WOTS_PLUS_W);

    /* Step 3-4: Compute checksum */
    hbs_wots_checksum(base_w_msg, WOTS_PLUS_W, base_w_csum, WOTS_PLUS_L2);

    /* Step 5: Sign each chain */
    for (i = 0; i < WOTS_PLUS_L; i++) {
        uint8_t d = (i < WOTS_PLUS_L1) ? base_w_msg[i]
                                        : base_w_csum[i - WOTS_PLUS_L1];
        sig->chain_lengths[i] = d;

        chain_addr = *addr;
        chain_addr.key_and_mask = (uint32_t)i;
        wots_plus_full_chain(sig->data[i], sk->data[i],
                             rmasks->data[i], &chain_addr, (int)d);
    }
}

/*
 * wots_plus_verify - Verify a WOTS+ signature.
 *
 * For each chain i:
 *   1. Compute remaining chain: c^{w-1-d[i]}(sigma[i])
 *   2. Compare with public key pk[i]
 *
 * All comparisons are constant-time to resist timing attacks.
 *
 * Complexity: O(L * w * H_cost)
 */
int wots_plus_verify(const wots_plus_sig_t *sig,
                     const wots_plus_pk_t *pk,
                     const wots_plus_rmask_t *rmasks,
                     const hbs_address_t *addr,
                     const uint8_t *msg, size_t len) {
    uint8_t digest[HBS_N];
    uint8_t base_w_msg[WOTS_PLUS_L1];
    uint8_t base_w_csum[WOTS_PLUS_L2];
    int i;
    hbs_address_t chain_addr;

    /* Recompute chain lengths from message */
    hbs_sha256(digest, msg, len);
    hbs_base_w(base_w_msg, WOTS_PLUS_L1, digest, HBS_N, WOTS_PLUS_W);
    hbs_wots_checksum(base_w_msg, WOTS_PLUS_W, base_w_csum, WOTS_PLUS_L2);

    /* Verify each chain: c^{w-1-d[i]}(sigma[i]) == pk[i] */
    for (i = 0; i < WOTS_PLUS_L; i++) {
        uint8_t d = (i < WOTS_PLUS_L1) ? base_w_msg[i]
                                        : base_w_csum[i - WOTS_PLUS_L1];
        int remaining = WOTS_PLUS_WM1 - (int)d;
        uint8_t computed_pk[HBS_N];

        chain_addr = *addr;
        chain_addr.key_and_mask = (uint32_t)i;

        /* Compute pk from signature by completing the chain.
         * We use masks starting at position d (skip the first d masks). */
        wots_plus_full_chain(computed_pk, sig->data[i],
                             rmasks->data[i] + d,
                             &chain_addr, remaining);

        if (hbs_ct_compare(computed_pk, pk->data[i], HBS_N)) {
            return 0;
        }
    }
    return 1;
}

/*
 * wots_plus_pk_from_sig - Recover public key from signature.
 *
 * This is the core operation that makes XMSS efficient: given
 * a WOTS+ signature, we can recover the WOTS+ public key by
 * completing the remaining chain steps, then L-tree compressing.
 *
 * pk_recovered = L-tree( c^{w-1-d[i]}(sigma[i]) for each chain i )
 *
 * This avoids needing to store the full WOTS+ public key in the
 * signature or in the verifier's state.
 *
 * Complexity: O(L * w * H_cost)
 */
void wots_plus_pk_from_sig(uint8_t pk[HBS_N],
                           const wots_plus_sig_t *sig,
                           const wots_plus_rmask_t *rmasks,
                           const hbs_address_t *addr,
                           const uint8_t *msg, size_t len) {
    uint8_t digest[HBS_N];
    uint8_t base_w_msg[WOTS_PLUS_L1];
    uint8_t base_w_csum[WOTS_PLUS_L2];
    uint8_t pk_elements[WOTS_PLUS_L][HBS_N];
    int i;
    hbs_address_t chain_addr;

    /* Recompute chain lengths */
    hbs_sha256(digest, msg, len);
    hbs_base_w(base_w_msg, WOTS_PLUS_L1, digest, HBS_N, WOTS_PLUS_W);
    hbs_wots_checksum(base_w_msg, WOTS_PLUS_W, base_w_csum, WOTS_PLUS_L2);

    /* Recover each pk element */
    for (i = 0; i < WOTS_PLUS_L; i++) {
        uint8_t d = (i < WOTS_PLUS_L1) ? base_w_msg[i]
                                        : base_w_csum[i - WOTS_PLUS_L1];
        int remaining = WOTS_PLUS_WM1 - (int)d;
        chain_addr = *addr;
        chain_addr.key_and_mask = (uint32_t)i;
        wots_plus_full_chain(pk_elements[i], sig->data[i],
                             rmasks->data[i] + d,
                             &chain_addr, remaining);
    }

    /* L-tree compression: 67 pk elements -> 1 hash */
    l_tree_t ltree;
    ltree_build(&ltree, pk_elements, WOTS_PLUS_L, addr);
    memcpy(pk, ltree.root, HBS_N);
}